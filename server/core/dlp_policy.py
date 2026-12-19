"""CAKRA-35: endpoint agent policy per tenant, managed from the web.

What used to live only in dlp_config.json on each PC (channels on or off, watched
and allowed folders, file types, size limit, scan interval) and the prevent and
report destination lists that were fixed in code are kept here, one policy per
tenant. The agent pulls it with GET /api/dlp/agent/config.

Delivery is protected like the playbooks: the server signs the policy with the
playbook key (RS256). The agent refuses an unsigned or broken payload and every
version that is not newer than the one it runs (no replay), and keeps its last
good policy. A tenant that never saved a policy sends none, so agents keep their
local file. Old agents ignore the signed policy and only see the destination
lists, as before.

CAKRA-81: a destination can also be set to "Enkripsi" (encrypt_destinations, for
the labels in encrypt_labels). It is kept in report_destinations as well, so an
older agent still reports it. The tenant's public encryption key travels in the
signed body (`encryption`), see dlp_encrypt.py.

CAKRA-67: desktop chat apps (WhatsApp Desktop, Zoom) are a destination of their own,
`chat_apps` = {"action": block|report|local|off, "processes": [exe names]}. It is a
separate key and never part of prevent/report_destinations: agents up to 2.9.0 refuse
a policy whose lists name a destination they do not know, and ignore unknown keys.
CAKRA-68: `watermark` (on-screen watermark with the user's identity) is one more
key, validated and resolved per department in dlp_watermark.py. A save without the
key keeps the stored watermark, so an older page or API client never turns it off.

Not here, because it must stay in the installer: server address, device token,
TLS pin, Windows scheduled tasks and uninstall.
"""
from __future__ import annotations

import base64
import copy
import json
import math
import re
import threading
import time

from . import dlp_encrypt, dlp_playbooks, dlp_watermark, events, secure_audit, tenancy

SCHEMA = 1
CHANNELS = ("clipboard", "removable", "print", "cloud", "network", "local")
# Where the agent can really block (see _apply_local_prevent in dlp_agent.py).
BLOCKABLE = ("removable", "clipboard", "print")
# CAKRA-81: where the agent can replace a file with <name>.cakra (not text channels)
ENCRYPTABLE = ("removable", "cloud", "network", "local")
ENCRYPT_LABELS = ("Rahasia", "Internal")
# CAKRA-67: desktop chat apps. block = clipboard cleared before paste and the copy in the
# app's send folder quarantined; report; local = logged on the PC only; off = not watched.
CHAT_ACTIONS = ("block", "report", "local", "off")
CHAT_PROCESSES = ["WhatsApp.exe", "WhatsApp.Root.exe", "Zoom.exe"]
CHAT_MAX_PROCESSES = 20
_PROC_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}\.exe$", re.I)
LIMITS = {
    "paths": 50,            # per folder list
    "path_len": 260,        # Windows MAX_PATH
    "file_types": 64,
    "max_file_mb": (1, 100),
    "scan_interval": (30, 3600),
    # CAKRA-39: detection precision and scan load
    "path_exclusions": 50,
    "reason_len": (3, 200),
    "confidence_min": (0.50, 0.99),
    "confidence_strong": (0.50, 1.0),   # and never below confidence_min
    "dedup_window_seconds": (60, 86400),
    "per_file_timeout_seconds": (1, 120),
    "cpu_max_percent": (5, 90),
    "audit_hosts": 500,
}
SOURCE_CODE_EXTS = [".py", ".js", ".ts", ".java", ".cs", ".go", ".php", ".rb", ".c",
                    ".cpp", ".h", ".sql"]
FAIL_MODES = ("open", "closed")
DEFAULT_POLICY = {
    "channels": {name: True for name in CHANNELS},
    "watch_paths": [],      # empty: the agent keeps the folders of its local file
    "allowed_paths": [],    # never scanned, never reported
    "cloud_paths": [],      # extra synced folders (OneDrive and others are found anyway)
    "network_paths": [],    # extra mapped drives or shares
    "file_types": [".txt", ".csv", ".log", ".json", ".md", ".docx", ".pdf", ".xlsx",
                   ".pptx"],   # .pptx: CAKRA-58
    "max_file_mb": 8,
    "scan_interval": 60,
    "prevent_destinations": ["removable", "clipboard"],
    "report_destinations": ["network", "cloud", "print", "local"],
    # CAKRA-39 (agent 2.6.0). Older agents ignore these keys.
    "path_exclusions": [],  # [{"path", "reason"}], never scanned, reason required
    "source_code_skip": {"enabled": True, "extensions": list(SOURCE_CODE_EXTS),
                         "reason": "file kode sumber, bukan dokumen data"},
    "confidence_min": 0.90,
    "confidence_strong": 0.97,
    "dedup_window_seconds": 3600,
    "per_file_timeout_seconds": 10,
    "cpu_max_percent": 25,
    "audit_mode": False,    # detect and report only, never prevent
    "audit_hosts": [],      # PCs where audit mode is forced on (staged rollout)
    "fail_mode": {"default": "open"},  # plus optional per channel override
    # CAKRA-81 (opt-in). Older agents ignore these keys and only report.
    "encrypt_destinations": [],
    "encrypt_labels": ["Rahasia"],
    # CAKRA-67 (agent 2.10.0 and later). Older agents ignore it.
    "chat_apps": {"action": "report", "processes": list(CHAT_PROCESSES)},
    # CAKRA-68 (default off). Older agents ignore this key.
    "watermark": {**copy.deepcopy(dlp_watermark.DEFAULT), "targets": [], "unit_names": {}},
}
PATH_KEYS = ("watch_paths", "allowed_paths", "cloud_paths", "network_paths")
STALE_SECONDS = 86400   # a PC not seen for a day counts as offline
STATUS_MAX_ROWS = 5000
STATUS_MAX_ROWS_TENANT = 2000  # CAKRA-40 N7: one tenant cannot push out the others
POLICY_VERSION_SLACK = 1000    # CAKRA-40 M5: a reported version above the issued one + this is ignored

# C:\..., \\server\share, %USERPROFILE%\..., ~\... and /home/... (test machines)
_PATH_OK = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+|%[A-Za-z_][A-Za-z0-9_]*%|~|/)")
_EXT_OK = re.compile(r"^\.[a-z0-9]{1,10}$")
_HOST_OK = re.compile(r"[^A-Za-z0-9._-]")
_HOSTNAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VERSION_OK = re.compile(r"^[0-9]{1,4}(?:\.[0-9]{1,4}){0,3}$")

_lock = threading.Lock()
_signed: dict[str, dict] = {}   # tenant -> {"version", "key", "out"}


class PolicyError(ValueError):
    """Invalid policy; the message is shown to the admin (Indonesian). `field` is the
    policy key it is about, so the page can show it under that field."""
    field = ""


# The names the Settings page shows for each key (CAKRA-41 U9): an error names the
# field as the admin sees it, never the key.
FIELD_LABELS = {
    "channels": "Saluran yang dipantau",
    "watch_paths": "Folder dipantau",
    "allowed_paths": "Folder dikecualikan (lama)",
    "cloud_paths": "Folder cloud tambahan",
    "network_paths": "Folder jaringan tambahan",
    "file_types": "Jenis file",
    "max_file_mb": "Batas ukuran file (MB)",
    "scan_interval": "Interval scan (detik)",
    "prevent_destinations": "Tujuan yang diblokir",
    "report_destinations": "Tujuan yang dilaporkan",
    "path_exclusions": "Folder dikecualikan dengan alasan",
    "source_code_skip": "Lewati file kode sumber",
    "confidence_min": "Skor minimum",
    "confidence_strong": "Skor kuat",
    "dedup_window_seconds": "Jendela dedup (detik)",
    "per_file_timeout_seconds": "Batas waktu per file (detik)",
    "cpu_max_percent": "Batas CPU (%)",
    "audit_mode": "Mode audit",
    "audit_hosts": "PC uji coba mode audit",
    "fail_mode": "Jika pemindaian gagal",
    "encrypt_destinations": "Tujuan yang dienkripsi",
    "encrypt_labels": "Label yang dienkripsi",
    "chat_apps": "Aplikasi chat (WhatsApp, Zoom)",
    "watermark": "Watermark layar",
}
_SUB_LABELS = {"enabled": "aktif", "extensions": "ekstensi", "reason": "alasan"}


def _screen_error(exc: PolicyError) -> PolicyError:
    """The same error with the key replaced by its screen name; `field` keeps the key."""
    msg = str(exc)
    key = next((k for k in sorted(FIELD_LABELS, key=len, reverse=True)
                if re.match(r"%s\b" % re.escape(k), msg)), "")
    if not key:
        return exc
    rest = msg[len(key):]
    sub = re.match(r"\.([a-z_]+)", rest)
    if sub:
        rest = " (%s)%s" % (_SUB_LABELS.get(sub.group(1), sub.group(1)), rest[sub.end():])
    rest = re.sub(r"(\d+)\.00\b", r"\1", rest)
    rest = rest.replace(" true atau false", " ya atau tidak")
    out = PolicyError(FIELD_LABELS[key] + rest)
    out.field = key
    return out


class VersionConflict(PolicyError):
    """Somebody saved in between."""


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_agent_policy(
              tenant_id TEXT PRIMARY KEY, version INTEGER NOT NULL,
              policy_json TEXT NOT NULL, updated_by TEXT, updated_at REAL);
            CREATE TABLE IF NOT EXISTS dlp_agent_policy_history(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
              version INTEGER NOT NULL, policy_json TEXT NOT NULL,
              actor TEXT, ts REAL);
            CREATE INDEX IF NOT EXISTS idx_dlp_policy_hist
              ON dlp_agent_policy_history(tenant_id, version);
            CREATE TABLE IF NOT EXISTS dlp_agent_status(
              tenant_id TEXT NOT NULL, host TEXT NOT NULL,
              agent_version TEXT, policy_version INTEGER, policy_state TEXT,
              policy_error TEXT, last_seen REAL,
              PRIMARY KEY(tenant_id, host));
            """
        )
        # CAKRA-65: the agent's OS (X-Cakra-OS), e.g. "Windows 10", "Ubuntu 24.04 LTS"
        cols = {r[1] for r in c.execute("PRAGMA table_info(dlp_agent_status)")}
        if "agent_os" not in cols:
            c.execute("ALTER TABLE dlp_agent_status ADD COLUMN agent_os TEXT")
        # CAKRA-87: Linux desktop session and what works in it (X-Cakra-Desktop)
        if "agent_desktop" not in cols:
            c.execute("ALTER TABLE dlp_agent_status ADD COLUMN agent_desktop TEXT")


# ── validation ─────────────────────────────────────────────────────────────
def _path(item, name: str) -> str:
    if not isinstance(item, str):
        raise PolicyError("%s: setiap folder harus teks" % name)
    p = item.strip()
    if not p:
        return ""
    if len(p) > LIMITS["path_len"]:
        raise PolicyError("%s: folder lebih dari %d karakter" % (name, LIMITS["path_len"]))
    if any(ord(ch) < 32 for ch in p) or any(ch in p for ch in '<>"|?*'):
        raise PolicyError("%s: karakter tidak boleh dipakai di folder: %s" % (name, p[:80]))
    if ".." in re.split(r"[\\/]", p):
        raise PolicyError("%s: '..' tidak boleh dipakai: %s" % (name, p[:80]))
    if not _PATH_OK.match(p):
        raise PolicyError("%s: tulis folder lengkap, mis. C:\\Data atau "
                          "%%USERPROFILE%%\\Documents: %s" % (name, p[:80]))
    return p


def _paths(raw, name: str) -> list[str]:
    if raw is None:
        return []
    items = raw if isinstance(raw, (list, tuple)) else str(raw).splitlines()
    out: list[str] = []
    for item in items:
        p = _path(item, name)
        if p and p.lower() not in (x.lower() for x in out):
            out.append(p)
    if len(out) > LIMITS["paths"]:
        raise PolicyError("%s: maksimal %d folder" % (name, LIMITS["paths"]))
    return out


def _reason(raw, name: str) -> str:
    if not isinstance(raw, str):
        raise PolicyError("%s: alasan wajib diisi" % name)
    r = " ".join(raw.split())
    low, high = LIMITS["reason_len"]
    if len(r) < low:
        raise PolicyError("%s: alasan wajib diisi (minimal %d karakter)" % (name, low))
    if len(r) > high or any(ord(ch) < 32 for ch in r):
        raise PolicyError("%s: alasan maksimal %d karakter" % (name, high))
    return r


def _exclusions(raw) -> list[dict]:
    name = "path_exclusions"
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise PolicyError("%s harus daftar" % name)
    out: list[dict] = []
    for item in raw:
        if not isinstance(item, dict) or set(item) - {"path", "reason"}:
            raise PolicyError("%s: setiap baris berisi path dan reason" % name)
        p = _path(item.get("path"), name)
        if not p:
            if str(item.get("reason") or "").strip():
                raise PolicyError("%s: folder kosong" % name)
            continue
        reason = _reason(item.get("reason"), "%s %s" % (name, p[:60]))
        if p.lower() not in (x["path"].lower() for x in out):
            out.append({"path": p, "reason": reason})
    if len(out) > LIMITS["path_exclusions"]:
        raise PolicyError("%s: maksimal %d folder" % (name, LIMITS["path_exclusions"]))
    return out


def _exts(raw, name: str, required: bool) -> list[str]:
    if not isinstance(raw, (list, tuple)):
        raw = str(raw or "").replace(",", " ").split()
    out: list[str] = []
    for t in raw:
        if not isinstance(t, str):
            raise PolicyError("%s: jenis file harus teks" % name)
        e = t.strip().lower()
        if not e:
            continue
        e = e if e.startswith(".") else "." + e
        if not _EXT_OK.match(e):
            raise PolicyError("jenis file tidak valid: %s" % e[:20])
        if e not in out:
            out.append(e)
    if required and not out:
        raise PolicyError("%s: minimal satu jenis file" % name)
    if len(out) > LIMITS["file_types"]:
        raise PolicyError("%s: maksimal %d jenis file" % (name, LIMITS["file_types"]))
    return out


def _source_skip(raw) -> dict:
    name = "source_code_skip"
    if not isinstance(raw, dict) or set(raw) - {"enabled", "extensions", "reason"}:
        raise PolicyError("%s harus objek enabled, extensions, reason" % name)
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise PolicyError("%s.enabled harus true atau false" % name)
    exts = _exts(raw.get("extensions", SOURCE_CODE_EXTS), name, enabled)
    reason = raw.get("reason") or ""
    if enabled:
        reason = _reason(reason, name)
    elif reason:
        reason = _reason(reason, name)
    return {"enabled": enabled, "extensions": exts, "reason": reason}


def _ratio(raw, name: str, bounds: tuple[float, float]) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        raise PolicyError("%s harus angka" % name)
    try:
        n = float(raw)
    except (TypeError, ValueError):
        raise PolicyError("%s harus angka" % name)
    low, high = bounds
    if not math.isfinite(n) or not low - 1e-9 <= n <= high + 1e-9:
        raise PolicyError("%s harus antara %.2f dan %.2f" % (name, low, high))
    return round(n, 3)


def _flag(raw, name: str) -> bool:
    if not isinstance(raw, bool):
        raise PolicyError("%s harus true atau false" % name)
    return raw


def _hosts(raw) -> list[str]:
    name = "audit_hosts"
    if raw is None:
        return []
    items = raw if isinstance(raw, (list, tuple)) else str(raw).replace(",", " ").split()
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise PolicyError("%s: nama PC harus teks" % name)
        h = item.strip()
        if not h:
            continue
        if not _HOSTNAME_OK.match(h):
            raise PolicyError("%s: nama PC tidak valid: %s" % (name, h[:64]))
        if h.lower() not in (x.lower() for x in out):
            out.append(h)
    if len(out) > LIMITS["audit_hosts"]:
        raise PolicyError("%s: maksimal %d PC" % (name, LIMITS["audit_hosts"]))
    return out


def _fail_mode(raw) -> dict:
    name = "fail_mode"
    if not isinstance(raw, dict) or set(raw) - {"default", *CHANNELS}:
        raise PolicyError("%s hanya boleh: default, %s" % (name, ", ".join(CHANNELS)))
    out = {}
    for key in ("default", *CHANNELS):
        if key not in raw:
            continue
        v = raw[key]
        if v not in FAIL_MODES:
            raise PolicyError("%s.%s harus open atau closed" % (name, key))
        out[key] = v
    out.setdefault("default", "open")
    return out


def _number(raw, name: str, bounds: tuple[int, int]) -> int:
    if isinstance(raw, bool):
        raise PolicyError("%s harus angka" % name)
    try:
        n = int(raw)
        if float(raw) != n:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise PolicyError("%s harus bilangan bulat" % name)
    low, high = bounds
    if not low <= n <= high:
        raise PolicyError("%s harus antara %d dan %d" % (name, low, high))
    return n


def _dests(raw, name: str, allowed: tuple) -> list[str]:
    if not isinstance(raw, (list, tuple)):
        raise PolicyError("%s harus daftar" % name)
    out: list[str] = []
    for item in raw:
        d = str(item or "").strip().lower()
        if d not in allowed:
            raise PolicyError("%s: tujuan tidak dikenal: %s" % (name, d[:40]))
        if d not in out:
            out.append(d)
    return out


def _labels(raw, required: bool) -> list[str]:
    name = "encrypt_labels"
    if not isinstance(raw, (list, tuple)):
        raise PolicyError("%s harus daftar" % name)
    out: list[str] = []
    for item in raw:
        lab = next((x for x in ENCRYPT_LABELS if x.lower() == str(item or "").strip().lower()), "")
        if not lab:
            raise PolicyError("%s: label tidak dikenal: %s" % (name, str(item)[:40]))
        if lab not in out:
            out.append(lab)
    if required and not out:
        raise PolicyError("%s: pilih minimal satu label" % name)
    return out


def _chat_apps(raw) -> dict:
    name = "chat_apps"
    if not isinstance(raw, dict) or set(raw) - {"action", "processes"}:
        raise PolicyError("%s harus objek dengan action dan processes" % name)
    action = str(raw.get("action") or "").strip().lower()
    if action not in CHAT_ACTIONS:
        raise PolicyError("%s: tindakan tidak dikenal: %s" % (name, action[:20]))
    procs = raw.get("processes", CHAT_PROCESSES)
    if not isinstance(procs, (list, tuple)):
        raise PolicyError("%s: daftar proses harus daftar" % name)
    out: list[str] = []
    for item in procs:
        p = str(item or "").strip()
        if not p:
            continue
        if not p.lower().endswith(".exe"):
            p += ".exe"
        if not _PROC_OK.match(p):
            raise PolicyError("%s: nama proses tidak valid: %s" % (name, p[:40]))
        if p.lower() not in [x.lower() for x in out]:
            out.append(p)
    if len(out) > CHAT_MAX_PROCESSES:
        raise PolicyError("%s: paling banyak %d proses" % (name, CHAT_MAX_PROCESSES))
    if action != "off" and not out:
        raise PolicyError("%s: isi minimal satu nama proses" % name)
    return {"action": action, "processes": out}


def validate(values: dict) -> dict:
    """Full policy from an admin's input. Unknown keys are refused, missing keys
    take the default. Raises PolicyError, worded with the names on the screen."""
    try:
        return _validate(values)
    except PolicyError as exc:
        raise _screen_error(exc) from None


def _validate(values: dict) -> dict:
    if not isinstance(values, dict):
        raise PolicyError("kebijakan harus objek")
    unknown = sorted(set(values) - set(DEFAULT_POLICY))
    if unknown:
        raise PolicyError("kunci tidak dikenal: %s" % ", ".join(unknown[:5]))
    merged = {**DEFAULT_POLICY, **values}
    ch = merged["channels"]
    if not isinstance(ch, dict) or set(ch) - set(CHANNELS):
        raise PolicyError("channels hanya boleh: %s" % ", ".join(CHANNELS))
    channels = {}
    for name in CHANNELS:
        v = ch.get(name, True)
        if not isinstance(v, bool):
            raise PolicyError("channels.%s harus true atau false" % name)
        channels[name] = v
    if not any(channels.values()):
        raise PolicyError("minimal satu saluran harus aktif")
    out: dict = {"channels": channels}
    for key in PATH_KEYS:
        out[key] = _paths(merged[key], key)
    exts = _exts(merged["file_types"], "file_types", True)
    out["file_types"] = exts
    out["max_file_mb"] = _number(merged["max_file_mb"], "max_file_mb", LIMITS["max_file_mb"])
    out["scan_interval"] = _number(merged["scan_interval"], "scan_interval",
                                   LIMITS["scan_interval"])
    prevent = _dests(merged["prevent_destinations"], "prevent_destinations", BLOCKABLE)
    report = _dests(merged["report_destinations"], "report_destinations", CHANNELS)
    both = sorted(set(prevent) & set(report))
    if both:
        raise PolicyError("tujuan ada di dua daftar sekaligus: %s" % ", ".join(both))
    encrypt = _dests(merged["encrypt_destinations"], "encrypt_destinations", ENCRYPTABLE)
    both = sorted(set(prevent) & set(encrypt))
    if both:
        raise PolicyError("encrypt_destinations: tujuan tidak bisa diblokir dan dienkripsi "
                          "sekaligus: %s" % ", ".join(both))
    report += [d for d in encrypt if d not in report]   # older agents still report it
    out["prevent_destinations"] = prevent
    out["report_destinations"] = report
    out["encrypt_destinations"] = encrypt
    out["encrypt_labels"] = _labels(merged["encrypt_labels"], bool(encrypt))
    out["path_exclusions"] = _exclusions(merged["path_exclusions"])
    out["source_code_skip"] = _source_skip(merged["source_code_skip"])
    out["confidence_min"] = _ratio(merged["confidence_min"], "confidence_min",
                                   LIMITS["confidence_min"])
    out["confidence_strong"] = _ratio(merged["confidence_strong"], "confidence_strong",
                                      (out["confidence_min"], LIMITS["confidence_strong"][1]))
    for key in ("dedup_window_seconds", "per_file_timeout_seconds", "cpu_max_percent"):
        out[key] = _number(merged[key], key, LIMITS[key])
    out["audit_mode"] = _flag(merged["audit_mode"], "audit_mode")
    out["audit_hosts"] = _hosts(merged["audit_hosts"])
    out["fail_mode"] = _fail_mode(merged["fail_mode"])
    out["chat_apps"] = _chat_apps(merged["chat_apps"])
    try:   # CAKRA-68; derived keys (targets, unit_names) are added by save()
        out["watermark"] = dlp_watermark.validate(merged["watermark"])
    except dlp_watermark.WatermarkError as exc:
        raise PolicyError("watermark: %s" % exc) from None
    return out


def complete(stored: dict | None) -> dict:
    """A stored policy with the keys added later filled in from the defaults, so a
    policy saved before CAKRA-39 still reads (and signs) as a full policy."""
    out = copy.deepcopy(DEFAULT_POLICY)
    out.update(copy.deepcopy(stored or {}))
    return out


# ── storage ────────────────────────────────────────────────────────────────
def _row(tenant: str) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM dlp_agent_policy WHERE tenant_id=?", (tenant,)).fetchone()
    return dict(r) if r else None


def get(tenant: str = "default") -> dict:
    """What the Settings page shows. version 0 means: never saved, agents use
    their local file."""
    tenant = tenancy.normalize(tenant)
    row = _row(tenant)
    policy = complete(json.loads(row["policy_json"]) if row else None)
    return {"ok": True, "tenant": tenant, "version": int(row["version"]) if row else 0,
            "policy": policy, "updated_by": (row or {}).get("updated_by") or "",
            "updated_at": (row or {}).get("updated_at") or 0,
            "defaults": DEFAULT_POLICY, "channels": list(CHANNELS),
            "blockable": list(BLOCKABLE),
            "encryptable": list(ENCRYPTABLE), "encrypt_labels_all": list(ENCRYPT_LABELS),
            "chat_actions": list(CHAT_ACTIONS),
            "encryption": dlp_encrypt.describe(tenant),
            "limits": {k: list(v) if isinstance(v, tuple) else v for k, v in LIMITS.items()}}


def history(tenant: str = "default", limit: int = 20) -> list[dict]:
    tenant = tenancy.normalize(tenant)
    with events.db() as c:
        rows = c.execute("SELECT version,actor,ts FROM dlp_agent_policy_history "
                         "WHERE tenant_id=? ORDER BY version DESC LIMIT ?",
                         (tenant, max(1, min(200, int(limit))))).fetchall()
    return [dict(r) for r in rows]


def _changes(old: dict, new: dict) -> dict:
    return {k: {"old": old.get(k), "new": new.get(k)}
            for k in DEFAULT_POLICY if old.get(k) != new.get(k)}


def save(values: dict, actor: str, tenant: str = "default",
         expected_version: int | None = None) -> dict:
    """Validate, store as a new version and write old and new value to the audit
    chain. The caller checks that the actor is an admin of this tenant."""
    tenant = tenancy.normalize(tenant)
    if isinstance(values, dict) and "watermark" not in values:
        row = _row(tenant)   # CAKRA-68: keep the stored watermark
        if row:
            values = {**values, "watermark": dlp_watermark.strip(
                complete(json.loads(row["policy_json"])).get("watermark"))}
    policy = validate(values)
    try:
        dlp_watermark.check_units(tenant, policy["watermark"])
    except dlp_watermark.WatermarkError as exc:
        raise _screen_error(PolicyError("watermark: %s" % exc)) from None
    policy["watermark"] = dlp_watermark.complete(tenant, policy["watermark"])
    if policy["encrypt_destinations"]:
        dlp_encrypt.ensure_key(tenant, actor)   # CAKRA-81: before the version is issued
    with _lock:
        row = _row(tenant)
        cur = int(row["version"]) if row else 0
        if expected_version is not None and int(expected_version) != cur:
            raise VersionConflict("kebijakan sudah diubah orang lain (versi %d), muat ulang"
                                  % cur)
        old = complete(json.loads(row["policy_json"])) if row else {}
        if row and old == policy:
            return {"ok": True, "tenant": tenant, "version": cur, "changed": {}}
        # After a database restore the stored number can be lower than what PCs
        # already run; they would refuse every new version as a replay.
        with events.db() as c:
            seen = c.execute("SELECT COALESCE(MAX(policy_version),0) FROM dlp_agent_status "
                             "WHERE tenant_id=? AND policy_version<=?",
                             (tenant, cur + POLICY_VERSION_SLACK)).fetchone()[0]
        version = max(cur, int(seen or 0)) + 1
        now = time.time()
        raw = json.dumps(policy, sort_keys=True, separators=(",", ":"))
        with events.db(write=True) as c:
            c.execute("INSERT INTO dlp_agent_policy(tenant_id,version,policy_json,updated_by,"
                      "updated_at) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET "
                      "version=excluded.version,policy_json=excluded.policy_json,"
                      "updated_by=excluded.updated_by,updated_at=excluded.updated_at",
                      (tenant, version, raw, str(actor)[:64], now))
            c.execute("INSERT INTO dlp_agent_policy_history(tenant_id,version,policy_json,"
                      "actor,ts) VALUES(?,?,?,?,?)", (tenant, version, raw, str(actor)[:64], now))
        _signed.pop(tenant, None)
    changed = _changes(old, policy)
    secure_audit.append(actor, "DLP_AGENT_POLICY_CHANGED", {
        "tenant": tenant, "old_version": cur, "version": version, "changes": changed},
        target="dlp_agent_policy:%s" % tenant)
    return {"ok": True, "tenant": tenant, "version": version, "changed": changed,
            "policy": policy}


# ── delivery ───────────────────────────────────────────────────────────────
def signed(tenant: str = "default") -> dict:
    """Fields for GET /api/dlp/agent/config. Empty when no policy was saved."""
    tenant = tenancy.normalize(tenant)
    row = _row(tenant)
    if not row:
        return {"policy_version": 0}
    version = int(row["version"])
    wm = complete(json.loads(row["policy_json"])).get("watermark")
    if dlp_watermark.needs_refresh(tenant, wm):
        # CAKRA-68: a PC changed department; the agents only take a newer version
        try:
            save(dict(complete(json.loads(row["policy_json"]))), dlp_watermark.SYSTEM_ACTOR,
                 tenant, expected_version=version)
        except PolicyError:
            pass
        row = _row(tenant) or row
        version = int(row["version"])
    try:
        key = dlp_playbooks.key_fingerprint()
    except Exception:  # no signing key: agents keep their last good policy
        return {"policy_version": version}
    with _lock:
        last = _signed.get(tenant)
        if last and (last["version"], last["key"]) == (version, key):
            return dict(last["out"])
        policy = complete(json.loads(row["policy_json"]))
        body = {"schema": SCHEMA, "tenant": tenant, "version": version,
                "policy": policy, "issued_at": float(row.get("updated_at") or 0)}
        if policy.get("encrypt_destinations"):
            info = dlp_encrypt.public_info(tenant)   # public part only (CAKRA-81)
            if info:
                body["encryption"] = info
        raw = json.dumps(body, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
        out = {"policy_version": version,
               "policy_payload": base64.b64encode(raw).decode(),
               "policy_signature": dlp_playbooks.sign_bytes(raw),
               "policy_pubkey": dlp_playbooks.public_key(),
               "policy_key_sha256": key}
        _signed[tenant] = {"version": version, "key": key, "out": out}
        return dict(out)


def destinations(tenant: str = "default") -> tuple[list[str], list[str]]:
    """prevent and report lists for old agents (top level of the config)."""
    row = _row(tenancy.normalize(tenant))
    pol = complete(json.loads(row["policy_json"]) if row else None)
    return list(pol["prevent_destinations"]), list(pol["report_destinations"])


# ── which PC runs which version ────────────────────────────────────────────
def _clean_host(raw: str) -> str:
    return _HOST_OK.sub("", str(raw or ""))[:64]


def _issued_max(tenant: str) -> int:
    """Highest version this tenant ever issued (saved policy or history)."""
    with events.db() as c:
        cur = c.execute("SELECT COALESCE(MAX(version),0) FROM dlp_agent_policy WHERE tenant_id=?",
                        (tenant,)).fetchone()[0]
        hist = c.execute("SELECT COALESCE(MAX(version),0) FROM dlp_agent_policy_history "
                         "WHERE tenant_id=?", (tenant,)).fetchone()[0]
    return max(int(cur or 0), int(hist or 0))


def clean_os(raw: str) -> str:
    """X-Cakra-OS as sent by agent 2.11+: printable ASCII, at most 64 characters."""
    out = re.sub(r"[^A-Za-z0-9 ._()/-]", "", str(raw or ""))
    return re.sub(r"\s+", " ", out).strip()[:64]


# CAKRA-87: X-Cakra-Desktop from the Linux user-session agent, e.g.
# "session=wayland clipboard=xwayland chatapp=partial watermark=no remote=no".
DESKTOP_KEYS = ("session", "clipboard", "chatapp", "watermark", "remote")
_DESKTOP_TOKEN = re.compile(r"^([a-z]+)=([a-z0-9-]{1,16})$")
_SESSION_LABEL = {"x11": "X11", "wayland": "Wayland", "tty": "tanpa layar", "none": "tanpa layar"}


def clean_desktop(raw: str) -> str:
    """Known key=value pairs only, in a fixed order; "" for anything else."""
    found = {}
    for tok in str(raw or "").lower().split()[:10]:
        m = _DESKTOP_TOKEN.match(tok)
        if m and m.group(1) in DESKTOP_KEYS:
            found.setdefault(m.group(1), m.group(2))
    if "session" not in found:
        return ""
    return " ".join("%s=%s" % (k, found[k]) for k in DESKTOP_KEYS if k in found)


def desktop_note(raw: str) -> str:
    """Short Indonesian text for the PC lists: the session and the features that do
    not (fully) work in it, e.g. "Sesi Wayland · tidak didukung: watermark, Remote
    Assist · sebagian: aplikasi chat"."""
    d = dict(t.split("=", 1) for t in clean_desktop(raw).split() if "=" in t)
    if not d:
        return ""
    no, part = [], []
    if d.get("clipboard") == "none":
        no.append("clipboard")
    if d.get("chatapp") == "no":
        no.append("aplikasi chat")
    elif d.get("chatapp") == "partial":
        part.append("aplikasi chat (hanya aplikasi XWayland)")
    if d.get("watermark") == "no":
        no.append("watermark")
    elif d.get("watermark") == "xwayland":
        part.append("watermark (uji XWayland)")
    if d.get("remote") == "no":
        no.append("Remote Assist")
    elif d.get("remote") == "no-tk":
        no.append("Remote Assist (python3-tk belum terpasang)")
    out = "Sesi " + _SESSION_LABEL.get(d.get("session", ""), d.get("session", ""))
    if no:
        out += " · tidak didukung: " + ", ".join(no)
    if part:
        out += " · sebagian: " + ", ".join(part)
    return out


def record(tenant: str, host: str, agent_version: str = "", policy_version: str = "",
           state: str = "", error: str = "", agent_os: str = "", desktop: str = "") -> None:
    """Called on every config pull that names its host (agent 2.5.0 and later)."""
    host = _clean_host(host)
    if not host:
        return
    agent_os = clean_os(agent_os)
    desktop = clean_desktop(desktop)
    agent_version = str(agent_version or "").strip()
    agent_version = agent_version if _VERSION_OK.match(agent_version) else ""
    try:
        pv = max(0, min(10**9, int(str(policy_version or "0").strip() or 0)))
    except ValueError:
        pv = 0
    tenant = tenancy.normalize(tenant)
    if pv > _issued_max(tenant) + POLICY_VERSION_SLACK:
        pv = 0  # a PC cannot have run a version this tenant never issued
    state = state if state in ("applied", "local", "rejected") else ""
    error = re.sub(r"[\x00-\x1f]", " ", str(error or ""))[:200]
    with events.db() as c:
        # an older agent sends no OS: keep what a newer one reported before
        # only the Linux user-session loop sends a desktop: the daemon keeps it
        c.execute("INSERT INTO dlp_agent_status(tenant_id,host,agent_version,policy_version,"
                  "policy_state,policy_error,last_seen,agent_os,agent_desktop) "
                  "VALUES(?,?,?,?,?,?,?,?,?) "
                  "ON CONFLICT(tenant_id,host) DO UPDATE SET agent_version=excluded.agent_version,"
                  "policy_version=excluded.policy_version,policy_state=excluded.policy_state,"
                  "policy_error=excluded.policy_error,last_seen=excluded.last_seen,"
                  "agent_os=COALESCE(NULLIF(excluded.agent_os,''),dlp_agent_status.agent_os),"
                  "agent_desktop=COALESCE(NULLIF(excluded.agent_desktop,''),"
                  "dlp_agent_status.agent_desktop)",
                  (tenant, host, agent_version, pv, state, error, time.time(), agent_os,
                   desktop))
        nt = c.execute("SELECT COUNT(*) FROM dlp_agent_status WHERE tenant_id=?",
                       (tenant,)).fetchone()[0]
        if nt > STATUS_MAX_ROWS_TENANT:
            c.execute("DELETE FROM dlp_agent_status WHERE rowid IN (SELECT rowid FROM "
                      "dlp_agent_status WHERE tenant_id=? ORDER BY last_seen ASC LIMIT ?)",
                      (tenant, nt - STATUS_MAX_ROWS_TENANT))
        n = c.execute("SELECT COUNT(*) FROM dlp_agent_status").fetchone()[0]
        if n > STATUS_MAX_ROWS:
            c.execute("DELETE FROM dlp_agent_status WHERE rowid IN (SELECT rowid FROM "
                      "dlp_agent_status ORDER BY last_seen ASC LIMIT ?)", (n - STATUS_MAX_ROWS,))


def fleet(tenant: str = "default") -> dict:
    """PCs of a tenant: on the current version, behind, or still on the local file."""
    tenant = tenancy.normalize(tenant)
    row = _row(tenant)
    current = int(row["version"]) if row else 0
    now = time.time()
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT host,agent_version,policy_version,policy_state,policy_error,last_seen,"
            "COALESCE(agent_os,'') AS agent_os, COALESCE(agent_desktop,'') AS agent_desktop "
            "FROM dlp_agent_status WHERE tenant_id=? ORDER BY last_seen DESC LIMIT 500",
            (tenant,))]
    counts = {"current": 0, "behind": 0, "local": 0, "offline": 0}
    for r in rows:
        pv = int(r.get("policy_version") or 0)
        # No web policy yet: every PC runs its local file. Otherwise a PC on an
        # older version, or still on its local file, is behind.
        status = "local" if not current else "current" if pv >= current else "behind"
        r["status"] = status
        r["desktop_note"] = desktop_note(r.get("agent_desktop"))   # CAKRA-87
        r["online"] = now - float(r.get("last_seen") or 0) < STALE_SECONDS
        counts[status] += 1
        if not r["online"]:
            counts["offline"] += 1
    return {"ok": True, "tenant": tenant, "current_version": current, "hosts": rows,
            "counts": counts, "stale_seconds": STALE_SECONDS}
