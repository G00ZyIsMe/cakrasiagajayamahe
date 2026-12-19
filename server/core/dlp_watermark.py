"""CAKRA-68: on-screen watermark with the end user's identity.

The client wants the user's name faintly on screen, so a photo of the screen can be
traced to a person and a PC. The setting is one key of the signed agent policy
(``watermark`` in dlp_policy.DEFAULT_POLICY), so it travels with the same signature,
version and replay protection as the rest of the policy. Default off.

Admin input (Pengaturan > Kebijakan, card "Watermark layar"):
  enabled    on/off
  scope      all | units | hosts   (every PC, PCs of some departments, some PCs)
  units      iam unit ids (scope units); which PC is in which department is the
             mapping of Pengaturan > Kontrol USB (dlp_device_host_units)
  hosts      PC names (scope hosts)
  template   text with placeholders {nama} {user} {pc} {domain} {tanggal} {jam} {unit}
  opacity    percent, 3..40
  font_size  points, 10..48
  angle      degrees, -90..90 (positive: text rises to the right)
  density    1 (sparse) .. 5 (dense)

Derived by the server, signed, never taken from input:
  targets    canonical PC names the watermark applies to (scope units/hosts); the
             agent cannot know its own department, so the server resolves it
  unit_names {canonical PC: department name}, only when the template uses {unit}

A PC moved to another department changes the derived part; ``refresh()`` (called on
the config pull, throttled) then saves a new policy version, because an agent only
takes a newer version.

The agent (agent/python/cakra_watermark.py, user-session task CakraDlpWatermark)
reports what it shows in the header X-Cakra-Watermark (on, off, error) on its own
config pull; ``record()`` keeps it per PC.
"""
from __future__ import annotations

import copy
import re
import threading
import time

from . import dlp_token_bind, events, tenancy

PLACEHOLDERS = ("nama", "user", "pc", "domain", "tanggal", "jam", "unit")
SCOPES = ("all", "units", "hosts")
LIMITS = {
    "template_len": (3, 120),
    "opacity": (3, 40),
    "font_size": (10, 48),
    "angle": (-90, 90),
    "density": (1, 5),
    "units": 50,
    "hosts": 200,
}
DEFAULT = {
    "enabled": False,
    "scope": "all",
    "units": [],
    "hosts": [],
    "template": "{nama} · {pc} · {tanggal} {jam}",
    "opacity": 12,
    "font_size": 16,
    "angle": 30,
    "density": 3,
}
DERIVED = ("targets", "unit_names")
STATES = ("on", "off", "error", "unsupported")   # CAKRA-87: Wayland
STALE_SECONDS = 900          # no report for 15 minutes: the PC shows "tidak melapor"
REFRESH_SECONDS = 60         # derived part re-checked at most once a minute per tenant
STATUS_MAX_ROWS_TENANT = 2000
SYSTEM_ACTOR = "sistem:watermark"

_TOKEN = re.compile(r"\{([^{}]*)\}")
_HOSTNAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HOST_CHARS = re.compile(r"[^A-Za-z0-9._-]")
_last_refresh: dict[str, float] = {}
_refresh_lock = threading.Lock()


class WatermarkError(ValueError):
    """Invalid watermark input. The message names the field as on the screen."""


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_watermark_status(
              tenant_id TEXT NOT NULL, host TEXT NOT NULL, state TEXT,
              screens INTEGER, detail TEXT, last_seen REAL,
              PRIMARY KEY(tenant_id, host));
            """)


# ── validation ─────────────────────────────────────────────────────────────
def _int(raw, label: str, bounds: tuple[int, int]) -> int:
    if isinstance(raw, bool):
        raise WatermarkError("%s harus angka" % label)
    try:
        n = int(raw)
        if float(raw) != n:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise WatermarkError("%s harus bilangan bulat" % label)
    low, high = bounds
    if not low <= n <= high:
        raise WatermarkError("%s harus antara %d dan %d" % (label, low, high))
    return n


def check_template(raw) -> str:
    if not isinstance(raw, str):
        raise WatermarkError("teks watermark harus teks")
    text = " ".join(raw.split())
    low, high = LIMITS["template_len"]
    if not low <= len(text) <= high:
        raise WatermarkError("teks watermark harus %d sampai %d huruf" % (low, high))
    if any(ord(ch) < 32 or 0x7f <= ord(ch) < 0xa0 for ch in text):
        raise WatermarkError("teks watermark berisi karakter yang tidak boleh")
    for name in _TOKEN.findall(text):
        if name not in PLACEHOLDERS:
            raise WatermarkError("isian {%s} tidak dikenal; yang ada: %s" % (
                name[:20], ", ".join("{%s}" % p for p in PLACEHOLDERS)))
    if "{" in _TOKEN.sub("", text) or "}" in _TOKEN.sub("", text):
        raise WatermarkError("kurung kurawal { } hanya untuk isian, mis. {nama}")
    if not any(p in text for p in ("{nama}", "{user}")):
        raise WatermarkError("teks watermark harus memuat {nama} atau {user}")
    return text


def validate(raw) -> dict:
    """Admin input -> the watermark part of the policy (without the derived keys)."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise WatermarkError("pengaturan watermark harus objek")
    unknown = sorted(set(raw) - set(DEFAULT) - set(DERIVED))
    if unknown:
        raise WatermarkError("kunci tidak dikenal: %s" % ", ".join(unknown[:5]))
    merged = {**DEFAULT, **{k: v for k, v in raw.items() if k not in DERIVED}}
    if not isinstance(merged["enabled"], bool):
        raise WatermarkError("aktif harus ya atau tidak")
    scope = str(merged["scope"] or "").strip().lower()
    if scope not in SCOPES:
        raise WatermarkError("berlaku untuk: pilih semua PC, departemen, atau PC tertentu")
    units = merged["units"]
    if not isinstance(units, (list, tuple)):
        raise WatermarkError("departemen harus daftar")
    unit_ids: list[int] = []
    for u in units:
        try:
            uid = int(u)
            if isinstance(u, bool) or uid < 1:
                raise ValueError
        except (TypeError, ValueError):
            raise WatermarkError("departemen tidak valid")
        if uid not in unit_ids:
            unit_ids.append(uid)
    if len(unit_ids) > LIMITS["units"]:
        raise WatermarkError("maksimal %d departemen" % LIMITS["units"])
    hosts_raw = merged["hosts"]
    if isinstance(hosts_raw, str):
        hosts_raw = hosts_raw.replace(",", " ").split()
    if not isinstance(hosts_raw, (list, tuple)):
        raise WatermarkError("PC harus daftar")
    hosts: list[str] = []
    for h in hosts_raw:
        if not isinstance(h, str):
            raise WatermarkError("nama PC harus teks")
        h = h.strip()
        if not h:
            continue
        if not _HOSTNAME_OK.match(h):
            raise WatermarkError("nama PC tidak valid: %s" % h[:64])
        if dlp_token_bind.canon(h) not in (dlp_token_bind.canon(x) for x in hosts):
            hosts.append(h)
    if len(hosts) > LIMITS["hosts"]:
        raise WatermarkError("maksimal %d PC" % LIMITS["hosts"])
    if merged["enabled"] and scope == "units" and not unit_ids:
        raise WatermarkError("pilih minimal satu departemen")
    if merged["enabled"] and scope == "hosts" and not hosts:
        raise WatermarkError("isi minimal satu nama PC")
    return {
        "enabled": merged["enabled"],
        "scope": scope,
        "units": unit_ids if scope == "units" else [],
        "hosts": hosts if scope == "hosts" else [],
        "template": check_template(merged["template"]),
        "opacity": _int(merged["opacity"], "kepekatan (%)", LIMITS["opacity"]),
        "font_size": _int(merged["font_size"], "ukuran huruf", LIMITS["font_size"]),
        "angle": _int(merged["angle"], "sudut", LIMITS["angle"]),
        "density": _int(merged["density"], "kerapatan", LIMITS["density"]),
    }


def check_units(tenant: str, wm: dict) -> None:
    """Departments must belong to the tenant (checked on save, with the tenant)."""
    for uid in wm.get("units") or []:
        if not dlp_token_bind.unit(tenant, uid):
            raise WatermarkError("departemen #%s tidak ada" % uid)


# ── derived part (signed, per tenant) ─────────────────────────────────────
def _host_units(tenant: str) -> dict[str, int]:
    try:
        from . import dlp_device_policy
        return dlp_device_policy.host_units(tenant)
    except Exception:   # device policy tables not there yet
        return {}


def derive(tenant: str, wm: dict) -> dict:
    """``targets`` and ``unit_names`` for a validated watermark."""
    out: dict = {"targets": [], "unit_names": {}}
    if not wm.get("enabled"):
        return out
    tenant = tenancy.normalize(tenant)
    needs_units = wm["scope"] == "units" or "{unit}" in wm.get("template", "")
    hu = _host_units(tenant) if needs_units else {}
    if wm["scope"] == "hosts":
        out["targets"] = sorted({dlp_token_bind.canon(h) for h in wm["hosts"]} - {""})
    elif wm["scope"] == "units":
        want = {int(u) for u in wm["units"]}
        out["targets"] = sorted(h for h, uid in hu.items() if h and int(uid) in want)
    if "{unit}" in wm.get("template", ""):
        names = {str(u["id"]): u["name"] for u in dlp_token_bind.units(tenant)}
        scope_hosts = set(out["targets"]) if wm["scope"] != "all" else set(hu)
        out["unit_names"] = {h: str(names[str(uid)])[:60] for h, uid in sorted(hu.items())
                             if h in scope_hosts and str(uid) in names}
    return out


def complete(tenant: str, wm: dict) -> dict:
    """Validated watermark + its derived part, as stored and signed."""
    return {**wm, **derive(tenant, wm)}


def strip(wm: dict | None) -> dict:
    """The admin's part of a stored watermark (derived keys removed)."""
    return {k: copy.deepcopy(v) for k, v in (wm or DEFAULT).items() if k not in DERIVED}


def needs_refresh(tenant: str, stored: dict | None) -> bool:
    """True when the stored derived part no longer matches the departments."""
    wm = stored or {}
    if not wm.get("enabled"):
        return False
    if wm.get("scope") != "units" and "{unit}" not in str(wm.get("template", "")):
        return False
    now = time.time()
    with _refresh_lock:
        if now - _last_refresh.get(tenant, 0) < REFRESH_SECONDS:
            return False
        _last_refresh[tenant] = now
    try:
        fresh = derive(tenant, strip(wm))
    except Exception:
        return False
    return any(fresh[k] != wm.get(k, {} if k == "unit_names" else []) for k in DERIVED)


def forget_refresh(tenant: str | None = None) -> None:
    """Tests: let the next refresh check run at once."""
    with _refresh_lock:
        if tenant is None:
            _last_refresh.clear()
        else:
            _last_refresh.pop(tenant, None)


# ── what each PC reports ──────────────────────────────────────────────────
def record(tenant: str, host: str, state: str = "", detail: str = "") -> None:
    """X-Cakra-Watermark (on|off|error|unsupported) and X-Cakra-Watermark-Detail from the agent's
    watermark task. Nothing is stored when the header is absent (the DLP daemon's
    pull does not send it), so its pull never overwrites the watermark task's report."""
    state = str(state or "").strip().lower()
    if state not in STATES:
        return
    host = _HOST_CHARS.sub("", str(host or ""))[:64]
    if not host:
        return
    detail = re.sub(r"[\x00-\x1f\x7f]", " ", str(detail or ""))[:200]
    m = re.search(r"\bscreens=(\d{1,2})\b", detail)
    screens = int(m.group(1)) if m else None
    tenant = tenancy.normalize(tenant)
    with events.db(write=True) as c:
        c.execute("INSERT INTO dlp_watermark_status(tenant_id,host,state,screens,detail,last_seen)"
                  " VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id,host) DO UPDATE SET "
                  "state=excluded.state,screens=excluded.screens,detail=excluded.detail,"
                  "last_seen=excluded.last_seen",
                  (tenant, host, state, screens, detail, time.time()))
        n = c.execute("SELECT COUNT(*) FROM dlp_watermark_status WHERE tenant_id=?",
                      (tenant,)).fetchone()[0]
        if n > STATUS_MAX_ROWS_TENANT:
            c.execute("DELETE FROM dlp_watermark_status WHERE rowid IN (SELECT rowid FROM "
                      "dlp_watermark_status WHERE tenant_id=? ORDER BY last_seen ASC LIMIT ?)",
                      (tenant, n - STATUS_MAX_ROWS_TENANT))


def status(tenant: str) -> list[dict]:
    tenant = tenancy.normalize(tenant)
    now = time.time()
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT host,state,screens,detail,last_seen FROM dlp_watermark_status "
            "WHERE tenant_id=? ORDER BY last_seen DESC LIMIT 500", (tenant,))]
    for r in rows:
        r["reporting"] = now - float(r.get("last_seen") or 0) < STALE_SECONDS
    return rows


def applies(wm: dict, host: str) -> bool:
    """Same rule as the agent (cakra_watermark.applies)."""
    if not wm.get("enabled"):
        return False
    if wm.get("scope", "all") == "all":
        return True
    return dlp_token_bind.canon(host) in set(wm.get("targets") or [])


def page(tenant: str, policy_row: dict) -> dict:
    """GET /api/dlp/agent/watermark: setting, departments, known PCs, reports."""
    tenant = tenancy.normalize(tenant)
    wm = policy_row["policy"].get("watermark") or DEFAULT
    try:
        from . import dlp_device_policy
        known = [h["host"] for h in dlp_device_policy.hosts(tenant) if h.get("host")]
    except Exception:
        known = []
    reports = status(tenant)
    for r in reports:
        r["expected"] = applies(wm, r["host"])
    return {"ok": True, "tenant": tenant, "version": policy_row["version"],
            "watermark": wm, "defaults": DEFAULT, "placeholders": list(PLACEHOLDERS),
            "limits": {k: list(v) if isinstance(v, tuple) else v for k, v in LIMITS.items()},
            "units": dlp_token_bind.units(tenant), "known_hosts": known[:500],
            "status": reports, "stale_seconds": STALE_SECONDS,
            "targets_count": len(wm.get("targets") or []) if wm.get("scope") != "all" else None}
