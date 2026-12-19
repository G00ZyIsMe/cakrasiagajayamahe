"""CAKRA-66: the DLP agent is removed only with an uninstall code from the panel.

An employee must not be able to remove the agent from his own PC. The installer
(Install-PythonAgent.ps1 -Uninstall) and the other removal paths ask for a code
that an admin makes in Pengaturan > Koneksi for ONE PC (one endpoint token bound
to one PC):

  - online: the agent sends the code to POST /api/dlp/agent/uninstall with the
    token of the PC. The code must belong to that token, be the live one (one
    live code per PC; a new one replaces the old one), not be used and not be
    older than CODE_HOURS. Accepted = used up. Refused = audited, counted and
    stored as a DLP event (policy "agent-uninstall", action block): the tamper
    alert.
  - offline (PC without a network): the signed agent config carries the salted
    SHA-256 of the next OFFLINE_WINDOW codes of this PC (uninstall_payload, same
    RS256 key as the agent policy). The agent checks a code against that list on
    its own. A hash list gives nothing away: a code has 80 random bits, so it
    cannot be found from its hash, and the list differs per PC. Every entry has
    an expires_at (CAKRA-84): the real one for a live code, OFFLINE_DAYS after the
    list was made for a code not issued yet. Results are reported later through
    POST /api/dlp/agent/uninstall/report; an "ok" report counts only with the
    proof HMAC(code, tenant|token|n) of an issued code (report_proof), so a token
    alone can neither burn a live code, nor move the list, nor fake an official
    removal. Reports are rate limited and refused ones capped per token.

Codes are never stored. Code n of a token is HMAC(server key, tenant|token|n),
the key is a file in the data dir (keyfile.py); a row only says who made code n,
when, why, and whether it was used. Deleting the key file turns every code ever
made into garbage (rotation).

Honest limit: a local administrator can still stop and delete the agent by hand
(no kernel self-protection). This guards the supported removal paths and makes
every refused try visible on the panel.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import threading
import time
from pathlib import Path

from . import dlp_playbooks, dlp_token_bind, events, keyfile, secure_audit, tenancy

SCHEMA = 1
KIND = "uninstall_codes"
CODE_HOURS = 24
OFFLINE_WINDOW = 5            # codes the agent can check without the panel
FAIL_LIMIT = 10               # refused online tries per token per hour
FAIL_WINDOW = 3600.0
ATTEMPTS_KEEP = 20000         # rows per tenant (safety net)
ATTEMPTS_KEEP_TOKEN = 200     # rows per token: one PC cannot push out another's history
REPORT_REFUSED_LIMIT = 20     # offline "refused" items per token per hour that raise an alert
OFFLINE_DAYS = 14             # a code not issued yet when the list was made
N_MAX = 10 ** 9
REASON_MAX = 200
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"   # Crockford base32
_CODE_LEN = 16
_lock = threading.Lock()
_key_cache: dict[str, bytes] = {}


class UninstallError(ValueError):
    """Shown to the admin (Indonesian)."""


class CodeRefused(Exception):
    def __init__(self, reason: str, status: int = 403) -> None:
        super().__init__(reason)
        self.reason, self.status = reason, status


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_uninstall_codes(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tenant_id TEXT NOT NULL, token_id INTEGER NOT NULL, host TEXT,
              idx INTEGER NOT NULL, issued_by TEXT, issued_at REAL, expires_at REAL,
              reason TEXT, state TEXT NOT NULL DEFAULT 'live',
              used_at REAL, used_via TEXT,
              UNIQUE(token_id, idx));
            CREATE TABLE IF NOT EXISTS dlp_uninstall_state(
              token_id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL,
              version INTEGER NOT NULL DEFAULT 0, spent INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS dlp_uninstall_attempts(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tenant_id TEXT NOT NULL, token_id INTEGER, host TEXT, ts REAL,
              result TEXT, via TEXT, reason TEXT, user TEXT);
            CREATE INDEX IF NOT EXISTS ix_dlp_uninst_att ON dlp_uninstall_attempts(tenant_id, ts);
            """)


# ── codes ────────────────────────────────────────────────────────────────────
def _key() -> bytes:
    path = str(Path(events.DATA_DIR) / "uninstall_code.key")
    if path not in _key_cache:
        _key_cache[path] = keyfile.load_or_create(Path(path))
    return _key_cache[path]


def normalize(raw) -> str:
    """What the user typed -> 16 Crockford characters (O=0, I/L=1, no dashes)."""
    s = re.sub(r"[\s\-_.]", "", str(raw or "")).upper()
    s = s.replace("O", "0").replace("I", "1").replace("L", "1")
    return s if len(s) == _CODE_LEN and all(ch in _ALPHABET for ch in s) else ""


def pretty(code: str) -> str:
    return "-".join(code[i:i + 4] for i in range(0, len(code), 4))


def _code(tenant: str, token_id: int, idx: int) -> str:
    mac = hmac.new(_key(), ("cakra-uninstall|v1|%s|%d|%d" % (tenant, token_id, idx)).encode(),
                   hashlib.sha256).digest()
    n = int.from_bytes(mac[:10], "big")          # 80 bits
    return "".join(_ALPHABET[(n >> (5 * i)) & 31] for i in range(_CODE_LEN - 1, -1, -1))


def code_hash(tenant: str, token_id: int, idx: int, code: str) -> str:
    """Same formula as agent/python/uninstall_guard.py code_hash()."""
    return hashlib.sha256(("cakra-uninstall|%s|%d|%d|%s" % (tenant, token_id, idx, code))
                          .encode()).hexdigest()


def report_proof(tenant: str, token_id: int, idx: int, code: str) -> str:
    """Same formula as agent/python/uninstall_guard.report_proof: shows the agent
    really had code n without sending the code."""
    return hmac.new(str(code).encode(), ("cakra-uninstall-report|v1|%s|%d|%d" % (
        tenant, int(token_id), int(idx))).encode(), hashlib.sha256).hexdigest()


# ── state per token ──────────────────────────────────────────────────────────
def _token(tenant: str, token_id: int) -> dict:
    with events.db() as c:
        r = c.execute("SELECT * FROM dlp_ingest_tokens WHERE id=? AND tenant_id=?",
                      (int(token_id), tenancy.normalize(tenant))).fetchone()
    if not r:
        raise UninstallError("Token tidak ditemukan.")
    tok = dict(r)
    tok.pop("token_hash", None)
    return tok


def _state(c, token_id: int, tenant: str) -> dict:
    r = c.execute("SELECT * FROM dlp_uninstall_state WHERE token_id=?", (token_id,)).fetchone()
    if r:
        return dict(r)
    c.execute("INSERT INTO dlp_uninstall_state(token_id,tenant_id,version,spent) VALUES(?,?,0,0)",
              (token_id, tenant))
    return {"token_id": token_id, "tenant_id": tenant, "version": 0, "spent": 0}


def _bump(c, token_id: int, spent: int | None = None) -> None:
    if spent is None:
        c.execute("UPDATE dlp_uninstall_state SET version=version+1 WHERE token_id=?", (token_id,))
    else:
        c.execute("UPDATE dlp_uninstall_state SET version=version+1, spent=MAX(spent,?) "
                  "WHERE token_id=?", (int(spent), token_id))


def _sweep(c, token_id: int, now: float) -> None:
    """Live codes past their time become 'expired' (and leave the offline list)."""
    rows = c.execute("SELECT idx FROM dlp_uninstall_codes WHERE token_id=? AND state='live' "
                     "AND expires_at<=?", (token_id, now)).fetchall()
    if rows:
        c.execute("UPDATE dlp_uninstall_codes SET state='expired' WHERE token_id=? AND "
                  "state='live' AND expires_at<=?", (token_id, now))
        _bump(c, token_id, max(int(r["idx"]) for r in rows))


def issue(tenant: str, token_id: int, actor: str, reason: str = "",
          hours: int = CODE_HOURS) -> dict:
    """A new code for the PC of an endpoint token. Shown once; an older live code
    of the same PC stops working."""
    tenant = tenancy.normalize(tenant)
    reason = " ".join(str(reason or "").split())[:REASON_MAX]
    if not reason:
        raise UninstallError("Isi alasan uninstall.")
    tok = _token(tenant, token_id)
    if str(tok.get("channel")) != "endpoint" or not int(tok.get("enabled") or 0):
        raise UninstallError("Kode uninstall hanya untuk token agen DLP yang masih aktif.")
    if dlp_token_bind.binding(tok) != "pc":
        raise UninstallError("Token bersama (lama) dipakai banyak PC. Ganti dulu dengan token "
                             "per PC, lalu buat kode untuk PC itu.")
    host = str(tok.get("bound_host") or "")
    if not host:
        raise UninstallError("Token ini belum dipakai PC mana pun, jadi belum ada agen yang "
                             "perlu dicopot.")
    hours = max(1, min(72, int(hours or CODE_HOURS)))
    now = time.time()
    tid = int(tok["id"])
    with _lock, events.db(write=True) as c:
        _state(c, tid, tenant)
        _sweep(c, tid, now)
        old = c.execute("SELECT idx FROM dlp_uninstall_codes WHERE token_id=? AND state='live'",
                        (tid,)).fetchall()
        if old:
            c.execute("UPDATE dlp_uninstall_codes SET state='replaced' WHERE token_id=? AND "
                      "state='live'", (tid,))
        top = c.execute("SELECT MAX(idx) m FROM dlp_uninstall_codes WHERE token_id=?",
                        (tid,)).fetchone()["m"] or 0
        idx = int(top) + 1
        c.execute("INSERT INTO dlp_uninstall_codes(tenant_id,token_id,host,idx,issued_by,"
                  "issued_at,expires_at,reason,state) VALUES(?,?,?,?,?,?,?,?,'live')",
                  (tenant, tid, host, idx, str(actor)[:64], now, now + hours * 3600, reason))
        _bump(c, tid, idx - 1)
    secure_audit.append(actor, "DLP_UNINSTALL_CODE_ISSUED", {
        "tenant": tenant, "token_id": tid, "host": host, "n": idx, "hours": hours,
        "reason": reason, "replaced": len(old)}, target="dlp_token:%d" % tid)
    return {"ok": True, "token_id": tid, "host": host, "code": pretty(_code(tenant, tid, idx)),
            "n": idx, "expires_at": now + hours * 3600, "hours": hours,
            "note": "simpan kode ini sekarang; tidak ditampilkan lagi"}


# ── what the agent gets in its config ────────────────────────────────────────
def config_fields(tenant: str, tok: dict | None) -> dict:
    """Signed offline list for the PC of this token (endpoint, bound to one PC).
    Empty for panel calls, shared tokens and when there is no signing key."""
    if not tok or dlp_token_bind.binding(tok) != "pc" or not tok.get("bound_host"):
        return {}
    tenant = tenancy.normalize(tenant)
    tid = int(tok["id"])
    now = time.time()
    with _lock, events.db(write=True) as c:
        st = _state(c, tid, tenant)
        _sweep(c, tid, now)
        st = dict(c.execute("SELECT * FROM dlp_uninstall_state WHERE token_id=?",
                            (tid,)).fetchone())
        live = {int(r["idx"]): float(r["expires_at"] or 0) for r in c.execute(
            "SELECT idx, expires_at FROM dlp_uninstall_codes WHERE token_id=? AND state='live'",
            (tid,))}
    version = int(st["version"]) + 1     # version 0 = nothing issued yet, still signed
    try:
        key = dlp_playbooks.key_fingerprint()
    except Exception:
        return {"uninstall_version": version}
    first = int(st["spent"]) + 1
    codes = []
    for idx in range(first, first + OFFLINE_WINDOW):
        item = {"n": idx, "sha256": code_hash(tenant, tid, idx, _code(tenant, tid, idx)),
                # N19: every code ends; one not issued yet ends OFFLINE_DAYS after this list
                "expires_at": live.get(idx) or int(now + OFFLINE_DAYS * 86400)}
        codes.append(item)
    payload = {"schema": SCHEMA, "kind": KIND, "tenant": tenant, "token_id": tid,
               "host": str(tok.get("bound_host")), "version": version, "spent": first - 1,
               "made_at": int(now), "codes": codes}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {"uninstall_version": version,
            "uninstall_payload": base64.b64encode(raw).decode(),
            "uninstall_signature": dlp_playbooks.sign_bytes(raw),
            "uninstall_pubkey": dlp_playbooks.public_key(),
            "uninstall_key_sha256": key}


# ── checks from the agent ────────────────────────────────────────────────────
def _fails_last_hour(token_id: int, now: float, via: str = "online") -> int:
    """Refused tries counted for the lockout. 'blocked' rows (tries made while
    locked out) do not count, so the lockout does not extend itself (N17)."""
    with events.db() as c:
        return int(c.execute(
            "SELECT COUNT(*) n FROM dlp_uninstall_attempts WHERE token_id=? AND result='refused' "
            "AND via=? AND ts>?", (token_id, via, now - FAIL_WINDOW)).fetchone()["n"])


def _attempt(tenant: str, tok: dict, host: str, result: str, via: str, reason: str,
             user: str = "", ts: float | None = None) -> None:
    with events.db(write=True) as c:
        c.execute("INSERT INTO dlp_uninstall_attempts(tenant_id,token_id,host,ts,result,via,"
                  "reason,user) VALUES(?,?,?,?,?,?,?,?)",
                  (tenant, int(tok["id"]), host[:64], ts or time.time(), result, via,
                   str(reason)[:200], str(user or "")[:128]))
        # N5: per token first, so a flood from one PC cannot erase another PC's history
        c.execute("DELETE FROM dlp_uninstall_attempts WHERE token_id=? AND id NOT IN ("
                  "SELECT id FROM dlp_uninstall_attempts WHERE token_id=? ORDER BY id DESC "
                  "LIMIT ?)", (int(tok["id"]), int(tok["id"]), ATTEMPTS_KEEP_TOKEN))
        c.execute("DELETE FROM dlp_uninstall_attempts WHERE tenant_id=? AND id NOT IN ("
                  "SELECT id FROM dlp_uninstall_attempts WHERE tenant_id=? ORDER BY id DESC "
                  "LIMIT ?)", (tenant, tenant, ATTEMPTS_KEEP))


def _tamper_event(tenant: str, tok: dict, host: str, via: str, reason: str, user: str,
                  ts: float) -> None:
    """A refused uninstall becomes a DLP event: Event DLP, alert, dashboard."""
    from . import dlp
    ev = {"ts": int(ts), "channel": "endpoint", "host": host, "user": user or "",
          "policy": "agent-uninstall", "action": "block", "severity": "high",
          "data_class": "TAMPER", "destination": "agen DLP", "destination_type": "local",
          "path": "uninstall agen (%s)" % via, "confidence": 1.0,
          "validators": ["uninstall-guard"], "match_count": 1,
          "evidence": "kode uninstall ditolak: %s" % reason[:120],
          "reason_codes": ["UNINSTALL_REFUSED"], "activity": "local", "score": 1.0,
          "strength": "strong", "audit": False,
          "event_id": hashlib.sha256(("uninstall|%d|%s|%s|%.3f" % (
              int(tok["id"]), host, via, ts)).encode()).hexdigest()}
    try:
        dlp.ingest("endpoint", [ev], actor="dlp:%s" % tok.get("name", "agent"),
                   tenant=tenant, host=host, token=tok)
    except Exception as e:   # the audit line below is still written
        events.audit("system", "DLP_UNINSTALL_EVENT_FAILED", str(e)[:200])


def _refused(tenant: str, tok: dict, host: str, via: str, reason: str, user: str = "",
             ts: float | None = None) -> None:
    ts = ts or time.time()
    _attempt(tenant, tok, host, "refused", via, reason, user, ts)
    secure_audit.append("dlp:%s" % tok.get("name", "agent"), "DLP_UNINSTALL_REFUSED", {
        "tenant": tenant, "token_id": int(tok["id"]), "host": host, "via": via,
        "reason": reason, "user": user}, target="dlp_token:%d" % int(tok["id"]))
    _tamper_event(tenant, tok, host, via, reason, user, ts)


def _shared_guard(tok: dict) -> None:
    """N18: an old shared token has no PC of its own; the host would come from the
    request header, so it could raise a tamper alert in another PC's name. Refused
    before anything is written."""
    if dlp_token_bind.binding(tok) != "pc":
        raise CodeRefused("token bersama (lama) tidak bisa memakai kode uninstall")


def verify(tok: dict, header_host: str, code_raw, user: str = "") -> dict:
    """Online check by the agent of the PC. Raises CodeRefused."""
    _shared_guard(tok)
    tenant = tenancy.normalize(tok.get("tenant_id") or "default")
    host = dlp_token_bind.enforce(tok, header_host) or dlp_token_bind.clean_host(header_host)
    tid = int(tok["id"])
    now = time.time()
    code = normalize(code_raw)
    hit = None
    with _lock, events.db(write=True) as c:
        _state(c, tid, tenant)
        _sweep(c, tid, now)
        if code:
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM dlp_uninstall_codes WHERE token_id=? ORDER BY idx DESC LIMIT 50",
                (tid,))]
            hit = next((r for r in rows if hmac.compare_digest(
                _code(tenant, tid, int(r["idx"])), code)), None)
        if hit and hit["state"] == "live":
            c.execute("UPDATE dlp_uninstall_codes SET state='used', used_at=?, used_via='online' "
                      "WHERE id=?", (now, hit["id"]))
            _bump(c, tid, int(hit["idx"]))
    if hit and hit["state"] == "live":
        # N17: the live code of IT is accepted even during a lockout (80 random bits:
        # the lockout only has to slow down noise, not guessing)
        _attempt(tenant, tok, host, "ok", "online", "", user, now)
        secure_audit.append("dlp:%s" % tok.get("name", "agent"), "DLP_UNINSTALL_CODE_USED", {
            "tenant": tenant, "token_id": tid, "host": host, "n": int(hit["idx"]),
            "via": "online", "user": user}, target="dlp_token:%d" % tid)
        return {"ok": True, "host": host, "n": int(hit["idx"])}
    if _fails_last_hour(tid, now) >= FAIL_LIMIT:
        _attempt(tenant, tok, host, "blocked", "online", "terlalu banyak percobaan", user)
        raise CodeRefused("terlalu banyak percobaan; coba lagi dalam 1 jam", 429)
    if not code:
        _refused(tenant, tok, host, "online", "format kode salah", user)
        raise CodeRefused("kode uninstall salah")
    why = {"used": "kode sudah dipakai", "expired": "kode kedaluwarsa",
           "replaced": "kode sudah diganti kode baru"}.get((hit or {}).get("state"),
                                                          "kode uninstall salah")
    _refused(tenant, tok, host, "online", why, user)
    raise CodeRefused(why)


def _offline_ok(tenant: str, tok: dict, host: str, it: dict, user: str, ts: float) -> str:
    """One offline "ok" item. 'used' when the proof matches an issued code,
    otherwise the reason it was not taken (nothing on the panel changes)."""
    tid = int(tok["id"])
    try:
        n = int(it.get("n"))
    except (TypeError, ValueError, OverflowError):
        return "nomor kode tidak valid"
    if not 1 <= n <= N_MAX:
        return "nomor kode tidak valid"
    proof = str(it.get("proof") or "").strip().lower()
    if not proof:
        return "laporan tanpa bukti kode (agen lama)"
    if not hmac.compare_digest(report_proof(tenant, tid, n, _code(tenant, tid, n)), proof):
        return "bukti kode tidak cocok"
    with _lock, events.db(write=True) as c:
        _state(c, tid, tenant)
        row = c.execute("SELECT id, state FROM dlp_uninstall_codes WHERE token_id=? AND idx=?",
                        (tid, n)).fetchone()
        if not row:
            return "kode #%d belum pernah dibuat" % n
        if row["state"] != "used":
            c.execute("UPDATE dlp_uninstall_codes SET state='used', used_at=?, "
                      "used_via='offline' WHERE id=?", (ts, row["id"]))
            _bump(c, tid, n)
    _attempt(tenant, tok, host, "ok", "offline", "", user, ts)
    secure_audit.append("dlp:%s" % tok.get("name", "agent"), "DLP_UNINSTALL_CODE_USED",
                        {"tenant": tenant, "token_id": tid, "host": host, "n": n,
                         "via": "offline", "user": user}, target="dlp_token:%d" % tid)
    return "used"


def report(tok: dict, header_host: str, items) -> dict:
    """Offline results the agent kept while the panel was away."""
    _shared_guard(tok)
    tenant = tenancy.normalize(tok.get("tenant_id") or "default")
    host = dlp_token_bind.enforce(tok, header_host) or dlp_token_bind.clean_host(header_host)
    tid = int(tok["id"])
    now = time.time()
    taken = dropped = 0
    unproven = []
    room = max(0, REPORT_REFUSED_LIMIT - _fails_last_hour(tid, now, "offline"))
    for it in list(items or [])[:50]:
        if not isinstance(it, dict):
            continue
        try:
            ts = float(it.get("ts") or now)
        except (TypeError, ValueError, OverflowError):
            ts = now
        ts = min(max(ts, now - 30 * 86400), now) if ts == ts else now
        user = str(it.get("user") or "")[:128]
        reason = " ".join(str(it.get("reason") or "").split())[:200]
        if it.get("result") == "ok":
            got = _offline_ok(tenant, tok, host, it, user, ts)
            if got == "used":
                taken += 1
            else:
                unproven.append(got)
                _attempt(tenant, tok, host, "unproven", "offline", got, user, ts)
        elif it.get("result") == "refused":
            if room <= 0:      # N5: one PC cannot flood the alerts
                dropped += 1
                continue
            room -= 1
            _refused(tenant, tok, host, "offline", reason or "kode uninstall salah", user, ts)
            taken += 1
    if unproven:
        secure_audit.append("dlp:%s" % tok.get("name", "agent"), "DLP_UNINSTALL_REPORT_UNPROVEN",
                            {"tenant": tenant, "token_id": tid, "host": host,
                             "items": len(unproven), "why": unproven[:5]},
                            target="dlp_token:%d" % tid)
    if dropped:
        secure_audit.append("dlp:%s" % tok.get("name", "agent"), "DLP_UNINSTALL_REPORT_CAPPED",
                            {"tenant": tenant, "token_id": tid, "host": host, "dropped": dropped},
                            target="dlp_token:%d" % tid)
    return {"ok": True, "taken": taken, "unproven": len(unproven), "dropped": dropped}


# ── what the admin sees ──────────────────────────────────────────────────────
def overview(tenant: str, limit: int = 30) -> dict:
    tenant = tenancy.normalize(tenant)
    now = time.time()
    with events.db() as c:
        codes = [dict(r) for r in c.execute(
            "SELECT token_id, host, idx AS n, issued_by, issued_at, expires_at, reason, state, "
            "used_at, used_via FROM dlp_uninstall_codes WHERE tenant_id=? ORDER BY id DESC "
            "LIMIT ?", (tenant, int(limit)))]
        attempts = [dict(r) for r in c.execute(
            "SELECT token_id, host, ts, result, via, reason, user FROM dlp_uninstall_attempts "
            "WHERE tenant_id=? ORDER BY id DESC LIMIT ?", (tenant, int(limit)))]
        refused = {int(r["token_id"]): int(r["n"]) for r in c.execute(
            "SELECT token_id, COUNT(*) n FROM dlp_uninstall_attempts WHERE tenant_id=? AND "
            "result='refused' AND ts>? GROUP BY token_id", (tenant, now - 30 * 86400))}
    for r in codes:
        if r["state"] == "live" and float(r["expires_at"] or 0) <= now:
            r["state"] = "expired"
    return {"ok": True, "hours": CODE_HOURS, "codes": codes, "attempts": attempts,
            "refused_30d": refused}
