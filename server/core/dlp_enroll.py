"""CAKRA-91: enrollment codes, to install the agent on hundreds of PCs at once.

An admin makes an enrollment code in Pengaturan > Koneksi: a name, how many PCs
may use it, how long it is valid (default 7 days, at most 90), optionally a
department (unit), whether Remote Assist tokens are issued as well, and a rollout
ring label (kept for CAKRA-90). The code is shown once; only its hash is stored.

The installer (-EnrollCode / --enroll-code / CAKRA_ENROLL_CODE) sends the code,
the PC name, the OS and a random per-install key to POST /api/dlp/agent/enroll.
The panel then makes a normal per-PC endpoint token bound to that PC (CAKRA-53),
plus a Remote Assist token when the code says so, and counts the PC against the
code. From then on the PC is a normal PC: its token is listed under Token
terdaftar with the code name, it is revoked as usual, and its uninstall codes
(CAKRA-66) work as for any other PC token.

Refused: wrong, revoked, expired or used-up code; a PC that already has a token
(or a Remote Assist agent) in the tenant, unless an admin allowed re-enrollment
for that PC token (then the old token is revoked), or the same install asks again
with the same install key (an installer that is run again after a failure).
Wrong codes are limited per IP address; enrollments per code per minute too.
Codes and tokens are never written to logs or the audit trail.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time

from . import dlp, dlp_token_bind, events, tenancy

DEFAULT_DAYS = 7
MAX_DAYS = 90
MAX_PCS = 5000
REENROLL_HOURS = 72          # an admin's "allow re-enrollment" lasts this long
CODE_GROUPS, GROUP_LEN = 5, 5   # 25 Crockford base32 characters = 125 bits
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

# Rate limits (in memory, one panel process).
WINDOW = 600.0               # seconds
BAD_PER_IP = 10              # wrong codes per IP per window, then 429 for the IP
REQ_PER_IP = 600             # all enroll requests per IP per window (NAT of an office)
PER_CODE_PER_MIN = 120       # enrollments per code per minute
LOG_KEEP = 5000              # enrollment log rows kept per tenant

_LOCK = threading.Lock()     # one enrollment at a time: host check + token + count
_RL_LOCK = threading.Lock()
_BAD: dict[str, list[float]] = {}
_REQ: dict[str, list[float]] = {}
_CODE_RATE: dict[int, list[float]] = {}
_AUDITED: dict[tuple, float] = {}


class EnrollError(Exception):
    def __init__(self, reason: str, status: int = 403, kind: str = "refused",
                 retry_after: int = 0) -> None:
        super().__init__(reason)
        self.reason, self.status, self.kind, self.retry_after = reason, status, kind, retry_after


# ── storage ──────────────────────────────────────────────────────────────
def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_enroll_codes(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
              name TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE, hint TEXT,
              max_pcs INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0,
              created_at REAL, created_by TEXT, expires_at REAL NOT NULL,
              revoked_at REAL, revoked_by TEXT, revoke_reason TEXT,
              unit_id INTEGER, unit_code TEXT, unit_name TEXT,
              issue_remote INTEGER NOT NULL DEFAULT 0, ring TEXT, last_used REAL);
            CREATE INDEX IF NOT EXISTS ix_dlp_enroll_codes_t ON dlp_enroll_codes(tenant_id, id);
            CREATE TABLE IF NOT EXISTS dlp_enroll_log(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
              code_id INTEGER, ts REAL, host TEXT, os TEXT, ip TEXT,
              result TEXT, token_id INTEGER, remote INTEGER, detail TEXT);
            CREATE INDEX IF NOT EXISTS ix_dlp_enroll_log_t ON dlp_enroll_log(tenant_id, id);
            """
        )
        cols = {r["name"] for r in c.execute("PRAGMA table_info(dlp_ingest_tokens)")}
        for col, typ in (("enroll_code_id", "INTEGER"), ("enroll_key_hash", "TEXT"),
                         ("reenroll_until", "REAL"), ("ring", "TEXT")):
            if col not in cols:
                c.execute("ALTER TABLE dlp_ingest_tokens ADD COLUMN %s %s" % (col, typ))


def normalize(raw) -> str:
    """CKE-ABCDE-... as typed: case, spaces and dashes do not matter; O=0, I/L=1."""
    s = re.sub(r"[\s-]", "", str(raw or "")).upper()
    if s.startswith("CKE"):
        s = s[3:]
    return s.translate(str.maketrans({"O": "0", "I": "1", "L": "1", "U": "V"}))


def _hash(norm: str) -> str:
    return hashlib.sha256(("cakra-enroll|v1|" + norm).encode()).hexdigest()


def _key_hash(key: str) -> str:
    return hashlib.sha256(("cakra-enroll-key|v1|" + key).encode()).hexdigest()


def _new_code() -> str:
    raw = "".join(secrets.choice(_ALPHABET) for _ in range(CODE_GROUPS * GROUP_LEN))
    return "CKE-" + "-".join(raw[i:i + GROUP_LEN] for i in range(0, len(raw), GROUP_LEN))


def _status(row: dict, now: float | None = None) -> str:
    now = now or time.time()
    if row.get("revoked_at"):
        return "revoked"
    if float(row.get("expires_at") or 0) <= now:
        return "expired"
    if int(row.get("used") or 0) >= int(row.get("max_pcs") or 0):
        return "used_up"
    return "active"


def _public(row: dict) -> dict:
    out = {k: row.get(k) for k in ("id", "name", "hint", "max_pcs", "used", "created_at",
                                    "created_by", "expires_at", "revoked_at", "revoked_by",
                                    "revoke_reason", "unit_id", "unit_code", "unit_name",
                                    "ring", "last_used")}
    out["issue_remote"] = bool(row.get("issue_remote"))
    out["remaining"] = max(0, int(row.get("max_pcs") or 0) - int(row.get("used") or 0))
    out["status"] = _status(row)
    return out


# ── admin ────────────────────────────────────────────────────────────────
def create(tenant: str, actor: str, name: str, max_pcs, expires_days=DEFAULT_DAYS,
           unit_id=None, issue_remote: bool = False, ring: str = "") -> dict:
    tenant = tenancy.normalize(tenant)
    name = " ".join(str(name or "").split())[:80]
    if not name:
        raise ValueError("Isi nama kode, mis. 'Gelombang 1 Keuangan'.")
    try:
        n = int(max_pcs)
    except (TypeError, ValueError):
        raise ValueError("Jumlah PC harus angka.")
    if not 1 <= n <= MAX_PCS:
        raise ValueError("Jumlah PC 1 sampai %d." % MAX_PCS)
    try:
        days = int(expires_days if expires_days not in (None, "") else DEFAULT_DAYS)
    except (TypeError, ValueError):
        raise ValueError("Masa berlaku harus angka (hari).")
    if not 1 <= days <= MAX_DAYS:
        raise ValueError("Masa berlaku 1 sampai %d hari." % MAX_DAYS)
    ring = re.sub(r"[^A-Za-z0-9 ._-]", "", str(ring or "")).strip()[:32]
    unit = None
    if unit_id not in (None, "", 0, "0"):
        unit = dlp_token_bind.unit(tenant, unit_id)
        if not unit:
            raise ValueError("Departemen tidak ditemukan.")
    code = _new_code()
    now = time.time()
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO dlp_enroll_codes(tenant_id,name,code_hash,hint,max_pcs,used,created_at,"
            "created_by,expires_at,unit_id,unit_code,unit_name,issue_remote,ring) "
            "VALUES(?,?,?,?,?,0,?,?,?,?,?,?,?,?)",
            (tenant, name, _hash(normalize(code)), code[-5:], n, now, str(actor)[:64],
             now + days * 86400, unit and unit["id"], unit and unit["code"],
             unit and unit["name"], 1 if issue_remote else 0, ring or None))
        cid = int(cur.lastrowid)
    events.audit(actor, "DLP_ENROLL_CODE_ADD", "#%d %s pc=%d exp=%dd%s%s%s" % (
        cid, tenant, n, days, " dept=%s" % unit["code"] if unit else "",
        " remote=1" if issue_remote else "", " ring=%s" % ring if ring else ""))
    return {"ok": True, "id": cid, "code": code, "name": name, "max_pcs": n,
            "expires_at": now + days * 86400, "issue_remote": bool(issue_remote),
            "ring": ring, "unit": unit,
            "note": "simpan kode ini sekali; tidak ditampilkan lagi"}


def list_codes(tenant: str) -> dict:
    tenant = tenancy.normalize(tenant)
    with events.db() as c:
        codes = [_public(dict(r)) for r in c.execute(
            "SELECT * FROM dlp_enroll_codes WHERE tenant_id=? ORDER BY id DESC LIMIT 200",
            (tenant,))]
        log = [dict(r) for r in c.execute(
            "SELECT l.id,l.code_id,l.ts,l.host,l.os,l.ip,l.result,l.token_id,l.remote,l.detail,"
            "c.name AS code_name FROM dlp_enroll_log l LEFT JOIN dlp_enroll_codes c "
            "ON c.id=l.code_id WHERE l.tenant_id=? ORDER BY l.id DESC LIMIT 100", (tenant,))]
    return {"ok": True, "codes": codes, "log": log, "max_days": MAX_DAYS,
            "default_days": DEFAULT_DAYS, "max_pcs": MAX_PCS}


def revoke(tenant: str, cid: int, actor: str, reason: str = "") -> dict:
    tenant = tenancy.normalize(tenant)
    why = " ".join(str(reason or "").split())[:120]
    with events.db(write=True) as c:
        row = c.execute("SELECT id, revoked_at FROM dlp_enroll_codes WHERE id=? AND tenant_id=?",
                        (int(cid), tenant)).fetchone()
        if not row:
            raise LookupError("kode tidak ditemukan")
        if row["revoked_at"]:
            return {"ok": True, "revoked": False}
        c.execute("UPDATE dlp_enroll_codes SET revoked_at=?, revoked_by=?, revoke_reason=? "
                  "WHERE id=?", (time.time(), str(actor)[:64], why or None, int(cid)))
    events.audit(actor, "DLP_ENROLL_CODE_DEL", "#%d %s%s" % (
        int(cid), tenant, " alasan=%s" % why if why else ""))
    return {"ok": True, "revoked": True}


def allow_reenroll(tenant: str, tid: int, actor: str) -> dict:
    """Let the PC of this endpoint token enroll again (REENROLL_HOURS); the next
    enrollment of that PC revokes this token."""
    tenant = tenancy.normalize(tenant)
    until = time.time() + REENROLL_HOURS * 3600
    with events.db(write=True) as c:
        row = c.execute("SELECT id, channel, bound_host, shared FROM dlp_ingest_tokens "
                        "WHERE id=? AND tenant_id=?", (int(tid), tenant)).fetchone()
        if not row:
            raise LookupError("token tidak ditemukan")
        if row["channel"] != "endpoint" or int(row["shared"] or 0) or not row["bound_host"]:
            raise ValueError("Daftar ulang hanya untuk token agen DLP yang sudah terikat ke satu PC.")
        c.execute("UPDATE dlp_ingest_tokens SET reenroll_until=? WHERE id=?", (until, int(tid)))
    events.audit(actor, "DLP_ENROLL_ALLOW_AGAIN", "#%d pc=%s %dh" % (
        int(tid), row["bound_host"], REENROLL_HOURS))
    return {"ok": True, "id": int(tid), "host": row["bound_host"], "until": until}


def code_names(ids) -> dict[int, str]:
    ids = sorted({int(i) for i in ids if i})
    if not ids:
        return {}
    with events.db() as c:
        return {int(r["id"]): r["name"] for r in c.execute(
            "SELECT id, name FROM dlp_enroll_codes WHERE id IN (%s)" % ",".join("?" * len(ids)),
            ids)}


# ── rate limits ──────────────────────────────────────────────────────────
def _hits(store: dict, key, window: float, now: float) -> list[float]:
    lst = [t for t in store.get(key, ()) if now - t < window]
    store[key] = lst
    if len(store) > 20000:
        for k in list(store)[:5000]:
            store.pop(k, None)
    return lst


def _check_ip(ip: str) -> None:
    now = time.monotonic()
    with _RL_LOCK:
        bad = _hits(_BAD, ip, WINDOW, now)
        req = _hits(_REQ, ip, WINDOW, now)
        if len(bad) >= BAD_PER_IP or len(req) >= REQ_PER_IP:
            oldest = min(bad if len(bad) >= BAD_PER_IP else req)
            raise EnrollError("Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.",
                              429, "rate", int(WINDOW - (now - oldest)) + 1)
        req.append(now)


def _bad_ip(ip: str) -> None:
    with _RL_LOCK:
        _hits(_BAD, ip, WINDOW, time.monotonic()).append(time.monotonic())


def _check_code_rate(cid: int) -> None:
    now = time.monotonic()
    with _RL_LOCK:
        lst = _hits(_CODE_RATE, cid, 60.0, now)
        if len(lst) >= PER_CODE_PER_MIN:
            raise EnrollError("Terlalu banyak pendaftaran dengan kode ini per menit. Coba lagi "
                              "sebentar lagi.", 429, "rate", int(60 - (now - lst[0])) + 1)
        lst.append(now)


def reset_limits() -> None:
    """Tests only."""
    with _RL_LOCK:
        _BAD.clear(), _REQ.clear(), _CODE_RATE.clear(), _AUDITED.clear()


def _audit_once(key: tuple, actor: str, action: str, detail: str, every: float = 300.0) -> None:
    now = time.monotonic()
    with _RL_LOCK:
        if now - _AUDITED.get(key, -1e9) < every:
            return
        _AUDITED[key] = now
    events.audit(actor, action, detail)


def _log(tenant: str, cid, host: str, os_name: str, ip: str, result: str,
         token_id=None, remote: bool = False, detail: str = "") -> None:
    with events.db() as c:
        c.execute("INSERT INTO dlp_enroll_log(tenant_id,code_id,ts,host,os,ip,result,token_id,"
                  "remote,detail) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (tenant, cid, time.time(), host, os_name, ip, result, token_id,
                   1 if remote else 0, detail[:200]))
        c.execute("DELETE FROM dlp_enroll_log WHERE tenant_id=? AND id <= (SELECT id FROM "
                  "dlp_enroll_log WHERE tenant_id=? ORDER BY id DESC LIMIT 1 OFFSET ?)",
                  (tenant, tenant, LOG_KEEP))


# ── agent ────────────────────────────────────────────────────────────────
def _existing(c, tenant: str, host: str) -> list[dict]:
    """Active endpoint tokens of this PC in the tenant (bound to it)."""
    key = dlp_token_bind.canon(host)
    rows = c.execute("SELECT id, name, bound_host, enroll_key_hash, reenroll_until, enroll_code_id "
                     "FROM dlp_ingest_tokens WHERE tenant_id=? AND channel='endpoint' AND "
                     "COALESCE(bound_host,'')<>'' AND COALESCE(shared,0)=0", (tenant,)).fetchall()
    return [dict(r) for r in rows if dlp_token_bind.canon(r["bound_host"]) == key]


def _remote_agent(c, tenant: str, host: str) -> dict | None:
    try:
        r = c.execute("SELECT agent_id, tenant_id FROM remote_agents WHERE agent_id=? AND "
                      "status='active'", (host,)).fetchone()
    except Exception:  # remote assist tables not created
        return None
    return dict(r) if r else None


def enroll(code: str, host: str, os_name: str = "", install_key: str = "", ip: str = "",
           header_host: str = "") -> dict:
    """Issue the tokens of one PC. Raises EnrollError (never echoes the code)."""
    ip = str(ip or "")[:64]
    _check_ip(ip)
    pc = dlp_token_bind.clean_host(host)
    if not pc:
        raise EnrollError("Nama PC kosong atau tidak valid.", 400, "input")
    hh = dlp_token_bind.clean_host(header_host)
    if hh and dlp_token_bind.canon(hh) != dlp_token_bind.canon(pc):
        raise EnrollError("Nama PC di permintaan tidak sama.", 400, "input")
    key = str(install_key or "").strip()
    if not _KEY_RE.match(key):
        raise EnrollError("Kunci instalasi tidak valid.", 400, "input")
    os_name = re.sub(r"[^\x20-\x7e]", "", str(os_name or ""))[:64]
    norm = normalize(code)
    if not 10 <= len(norm) <= 40:
        _bad_ip(ip)
        raise EnrollError("Kode pendaftaran salah.", 403, "bad_code")
    with events.db() as c:
        r = c.execute("SELECT * FROM dlp_enroll_codes WHERE code_hash=?", (_hash(norm),)).fetchone()
    if not r or not hmac.compare_digest(r["code_hash"], _hash(norm)):
        _bad_ip(ip)
        _audit_once(("bad", ip), "enroll", "DLP_ENROLL_BAD_CODE", "ip=%s pc=%s" % (ip, pc))
        raise EnrollError("Kode pendaftaran salah.", 403, "bad_code")
    row = dict(r)
    tenant, cid = row["tenant_id"], int(row["id"])
    actor = "enroll:%s" % row["name"]
    st = _status(row)
    if st != "active":
        msg = {"revoked": "Kode pendaftaran sudah dicabut.",
               "expired": "Kode pendaftaran sudah kedaluwarsa.",
               "used_up": "Kuota PC kode pendaftaran ini sudah habis."}[st]
        _log(tenant, cid, pc, os_name, ip, st)
        _audit_once((st, cid), actor, "DLP_ENROLL_REFUSED", "#%d %s pc=%s ip=%s" % (cid, st, pc, ip))
        raise EnrollError(msg + " Minta kode baru ke admin panel.", 403, st)
    _check_code_rate(cid)
    kh = _key_hash(key)
    with _LOCK:
        now = time.time()
        with events.db() as c:
            old = _existing(c, tenant, pc)
            ra = _remote_agent(c, tenant, pc)
        if ra and ra["tenant_id"] != tenant:
            ra_foreign = True
        else:
            ra_foreign = False
        same_install = bool(old) and all(o.get("enroll_key_hash") and
                                         hmac.compare_digest(o["enroll_key_hash"], kh) for o in old)
        allowed = bool(old) and all(float(o.get("reenroll_until") or 0) > now for o in old)
        if (old or (ra and not ra_foreign)) and not (same_install or allowed):
            _log(tenant, cid, pc, os_name, ip, "exists")
            _audit_once(("exists", cid, dlp_token_bind.canon(pc)), actor, "DLP_ENROLL_REFUSED",
                        "#%d sudah terdaftar pc=%s ip=%s" % (cid, pc, ip))
            raise EnrollError("PC %s sudah terdaftar di panel. Minta admin menekan 'Izinkan "
                              "daftar ulang' pada token PC ini, atau cabut tokennya." % pc,
                              409, "exists")
        # a retry of the same install with this same code does not use the quota again
        recount = not (same_install and all(o.get("enroll_code_id") == cid for o in old))
        if recount:
            with events.db(write=True) as c:
                got = c.execute("UPDATE dlp_enroll_codes SET used=used+1, last_used=? WHERE id=? "
                                "AND revoked_at IS NULL AND expires_at>? AND used<max_pcs",
                                (now, cid, now)).rowcount
            if not got:
                _log(tenant, cid, pc, os_name, ip, "used_up")
                raise EnrollError("Kuota PC kode pendaftaran ini sudah habis. Minta kode baru "
                                  "ke admin panel.", 403, "used_up")
        else:
            with events.db() as c:
                c.execute("UPDATE dlp_enroll_codes SET last_used=? WHERE id=?", (now, cid))
        try:
            tok = dlp.create_ingest_token(
                "endpoint", pc, "pendaftaran: %s" % row["name"], actor, tenant,
                dlp.TOKEN_TTL_DAYS, host=pc)
            with events.db() as c:
                c.execute("UPDATE dlp_ingest_tokens SET enroll_code_id=?, enroll_key_hash=?, ring=?, "
                          "dept_unit_id=?, dept_code=?, dept_name=? WHERE id=?",
                          (cid, kh, row.get("ring"), row.get("unit_id"), row.get("unit_code"),
                           row.get("unit_name"), int(tok["id"])))
        except Exception:
            if recount:
                with events.db() as c:
                    c.execute("UPDATE dlp_enroll_codes SET used=MAX(used-1,0) WHERE id=?", (cid,))
            raise
        for o in old:  # re-enrollment: the old token of this PC stops working
            dlp.revoke_ingest_token(int(o["id"]), actor, tenant,
                                    "daftar ulang" if not same_install else "pasang ulang")
        remote, remote_note = None, ""
        if row.get("issue_remote"):
            from . import remote_assist
            if os_name.lower().startswith("macos"):
                remote_note = "Mac belum punya Remote Assist; token remote tidak dibuat."
            elif not remote_assist.enabled():
                remote_note = "Remote Assist tidak aktif di panel; token remote tidak dibuat."
            elif ra_foreign:
                remote_note = "Nama PC ini dipakai tenant lain di Remote Assist; token remote tidak dibuat."
            else:
                try:
                    remote = remote_assist.provision_agent(pc, pc, actor, tenant)
                except ValueError as exc:
                    remote_note = "Token remote tidak dibuat: %s" % exc
    _log(tenant, cid, pc, os_name, ip, "reinstall" if old and same_install else
         ("again" if old else "ok"), int(tok["id"]), bool(remote), remote_note)
    events.audit(actor, "DLP_ENROLL_OK", "#%d pc=%s token=#%d os=%s ip=%s%s%s" % (
        cid, pc, int(tok["id"]), os_name or "-", ip, " remote=1" if remote else "",
        " ganti=%s" % ",".join("#%d" % int(o["id"]) for o in old) if old else ""))
    return {"ok": True, "host": pc, "token_id": int(tok["id"]), "dlp_token": tok["token"],
            "expires_at": tok["expires_at"],
            "remote_token": remote["token"] if remote else "",
            "remote_agent_id": remote["agent_id"] if remote else "",
            "remote_note": remote_note, "ring": row.get("ring") or "",
            "replaced": len(old)}
