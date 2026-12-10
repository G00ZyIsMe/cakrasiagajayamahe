"""Konektor DLP native: M365, Google Workspace, dan webhook CASB.

Prinsip:
  - Kredensial disimpan di config_json; API hanya mengembalikan versi bertopeng.
  - HTTP dilakukan di luar lock database. Tidak ada lock yang dipegang saat I/O.
  - Setiap konektor punya cursor sendiri (waktu alert terbaru yang tersimpan).
    Poll mundur OVERLAP detik dan membuang alert yang sudah tercatat di
    dlp_connector_seen; cursor baru maju setelah event tersimpan.
  - Webhook CASB diverifikasi HMAC-SHA256 sebelum menyentuh pipeline DLP.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from . import dlp, events, secret_config, tenancy

KINDS = ("m365", "google", "casb_webhook")
_SCOPE = "dlp_connectors"
_TOKEN_CACHE: dict[int, dict] = {}
GRAPH = "https://graph.microsoft.com/v1.0/security/alerts_v2"
GOOGLE = "https://alertcenter.googleapis.com/v1beta1/alerts"

FIRST_RUN = 86400      # a connector without history starts this far back
OVERLAP = 3600         # alerts can become visible after newer ones
PAGE = 50
MAX_PAGES = 40         # per request window; a fuller window is cut in half
MAX_WINDOWS = 10       # per poll, the next poll continues
ALERT_BATCH = 100      # cursor is saved after each batch
MAX_RESPONSE = 16_000_000

WEBHOOK_MAX_BODY = 1_000_000
WEBHOOK_SKEW = 300          # seconds a signed timestamp may be off
WEBHOOK_REPLAY = 6 * 3600   # the dedupe window of dlp.ingest

_LOCKS: dict[int, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()
_NEXT_CLEANUP = 0.0
MAX_BACKOFF = 3600
MAX_POLLS = 4               # connectors polled at the same time
_FAILS: dict[int, int] = {}  # failures in a row
_POLLING: set[int] = set()


class ConnectorError(Exception):
    def __init__(self, text: str, code: int = 0) -> None:
        super().__init__(text)
        self.code = code  # HTTP status, 0 when there was no answer


class WebhookRefused(ValueError):
    """One text for every reason, so a caller cannot probe for connectors."""

    def __init__(self) -> None:
        super().__init__("webhook ditolak")


def _lock(cid: int) -> threading.Lock:
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(int(cid), threading.Lock())


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_connectors(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, name TEXT,
              kind TEXT, config_json TEXT, enabled INTEGER DEFAULT 1,
              last_run REAL, last_status TEXT, last_error TEXT, cursor TEXT,
              tenant_id TEXT NOT NULL DEFAULT 'default');
            CREATE TABLE IF NOT EXISTS dlp_connector_seen(
              connector_id INTEGER, alert_id TEXT, created REAL, first_seen REAL,
              done INTEGER DEFAULT 0, PRIMARY KEY(connector_id, alert_id));
            """
        )
        tenancy.ensure_column(c, "dlp_connectors")
        cols = [r["name"] for r in c.execute("PRAGMA table_info(dlp_connectors)")]
        if "start_at" not in cols:  # alerts up to here are never fetched
            c.execute("ALTER TABLE dlp_connectors ADD COLUMN start_at REAL")
        secret_config.migrate(c, "dlp_connectors", _SCOPE)


def _row(r, mask: bool) -> dict:
    d = dict(r)
    cfg = secret_config.loads(d.pop("config_json", ""))
    d["config"] = (secret_config.mask if mask else secret_config.unseal)(cfg, _SCOPE)
    return d


def add_connector(name: str, kind: str, config: dict, actor: str = "operator",
                  tenant: str = "default") -> dict:
    kind = str(kind or "").strip().lower()
    if kind not in KINDS:
        raise ValueError("kind konektor harus m365, google, atau casb_webhook")
    name = str(name or "").strip()[:128]
    if not name:
        raise ValueError("nama konektor wajib")
    cfg = dict(config or {})
    _validate(kind, cfg)
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO dlp_connectors(ts,name,kind,config_json,enabled,tenant_id) "
            "VALUES(?,?,?,?,1,?)",
            (time.time(), name, kind, secret_config.dumps(secret_config.seal(cfg, _SCOPE)),
             tenancy.normalize(tenant)))
        cid = int(cur.lastrowid)
    events.audit(actor, "DLP_CONNECTOR_ADD", "#%d %s %s" % (cid, kind, name))
    return {"ok": True, "id": cid, "connector": get_connector(cid, tenant, mask=True)}


def _validate(kind: str, cfg: dict) -> None:
    if kind == "m365":
        for k in ("tenant_id", "client_id", "client_secret"):
            if not str(cfg.get(k) or "").strip():
                raise ValueError("m365 butuh tenant_id, client_id, client_secret")
    elif kind == "google":
        # _google_token only knows the refresh token, so a service account would
        # be saved and then fail at every poll
        if not all(str(cfg.get(k) or "").strip()
                   for k in ("client_id", "client_secret", "refresh_token")):
            raise ValueError("google butuh client_id, client_secret, refresh_token "
                             "(service account belum didukung)")
    elif kind == "casb_webhook":
        if not str(cfg.get("secret") or "").strip():
            raise ValueError("casb_webhook butuh secret HMAC")


def get_connector(cid: int, tenant: str | None = None,
                  mask: bool = False) -> dict | None:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        r = c.execute("SELECT * FROM dlp_connectors WHERE id=?%s" % w,
                      [int(cid), *args]).fetchone()
        return _row(r, mask) if r else None


def list_connectors(tenant: str | None = None, mask: bool = True) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        rows = c.execute(
            "SELECT * FROM dlp_connectors WHERE 1=1%s ORDER BY id DESC LIMIT 100" % w,
            args).fetchall()
    return [_row(r, mask) for r in rows]


def delete_connector(cid: int, actor: str = "operator",
                     tenant: str | None = None) -> dict:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        cur = c.execute("DELETE FROM dlp_connectors WHERE id=?%s" % w, [int(cid), *args])
        if cur.rowcount:
            c.execute("DELETE FROM dlp_connector_seen WHERE connector_id=?", (int(cid),))
    _TOKEN_CACHE.pop(int(cid), None)
    events.audit(actor, "DLP_CONNECTOR_DEL", "#%d" % int(cid))
    return {"ok": True}


def _http_json(url: str, method: str = "GET", headers: dict | None = None,
               body: bytes | None = None, timeout: int = 25) -> dict:
    req = urllib.request.Request(url, data=body, method=method,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise ConnectorError("respons lebih dari %d byte" % MAX_RESPONSE)
            return json.loads(raw.decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as e:
        detail = e.read(2000).decode("utf-8", "replace")
        raise ConnectorError("HTTP %s: %s" % (e.code, detail[:400]), e.code)
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise ConnectorError("%s: %s" % (type(e).__name__, str(e)[:300]))


def _post_form(url: str, form: dict) -> dict:
    data = urllib.parse.urlencode(form).encode()
    return _http_json(url, "POST", {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }, data)


def _m365_token(cid: int, cfg: dict) -> str:
    cached = _TOKEN_CACHE.get(cid)
    if cached and cached.get("exp", 0) > time.time() + 60:
        return cached["token"]
    tenant = str(cfg.get("tenant_id") or "common")
    out = _post_form(
        "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % tenant,
        {"client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
         "scope": "https://graph.microsoft.com/.default",
         "grant_type": "client_credentials"})
    token = str(out.get("access_token") or "")
    if not token:
        raise ConnectorError("M365 tidak mengembalikan access_token")
    _TOKEN_CACHE[cid] = {"token": token,
                         "exp": time.time() + int(out.get("expires_in") or 3600)}
    return token


def _google_token(cid: int, cfg: dict) -> str:
    cached = _TOKEN_CACHE.get(cid)
    if cached and cached.get("exp", 0) > time.time() + 60:
        return cached["token"]
    out = _post_form("https://oauth2.googleapis.com/token", {
        "client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
        "refresh_token": cfg["refresh_token"], "grant_type": "refresh_token"})
    token = str(out.get("access_token") or "")
    if not token:
        raise ConnectorError("Google tidak mengembalikan access_token")
    _TOKEN_CACHE[cid] = {"token": token,
                         "exp": time.time() + int(out.get("expires_in") or 3600)}
    return token


def _get(cid: int, cfg: dict, get_token, url: str) -> dict:
    """GET with the cached token; a token the provider no longer accepts is
    replaced once."""
    for last in (False, True):
        try:
            return _http_json(url, headers={"Authorization": "Bearer " + get_token(cid, cfg),
                                            "Accept": "application/json"})
        except ConnectorError as exc:
            if exc.code != 401:
                raise
            _TOKEN_CACHE.pop(cid, None)
            if last:
                raise
    return {}


# ── alert vendor → event DLP ──────────────────────────────────────────────
def _epoch(raw) -> float:
    """RFC 3339 as sent by both vendors (up to 9 decimals), 0.0 when invalid."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)",
                     str(raw or "").strip())
    if not m:
        return 0.0
    try:
        base = datetime.fromisoformat(m[1] + ("+00:00" if m[3] == "Z" else m[3]))
    except ValueError:
        return 0.0
    return base.timestamp() + float(m[2] or 0)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dicts(raw) -> list[dict]:
    return [x for x in raw if isinstance(x, dict)] if isinstance(raw, list) else []


def _outside(sender: str, recipients: list[str]) -> bool:
    """True when somebody outside gets it, or when the alert does not tell."""
    if not recipients:
        return True
    internal = set(dlp.settings()["internal_domains"]) or {
        sender.lower().rpartition("@")[2]}
    return any(r.lower().rpartition("@")[2] not in internal for r in recipients)


def _m365_map(a: dict) -> list[dict]:
    """alerts_v2 alert: one event per email in the evidence, or one without
    email fields when the alert is not about an email."""
    evidence = _dicts(a.get("evidence"))

    def kind(e: dict) -> str:
        return str(e.get("@odata.type") or "").rpartition(".")[2]

    account = ""
    for e in evidence:
        if kind(e) in ("userEvidence", "mailboxEvidence"):
            acc = e.get("userAccount") if isinstance(e.get("userAccount"), dict) else {}
            account = account or str(
                acc.get("userPrincipalName") or e.get("primaryAddress") or e.get("upn") or "")
    base = {
        "policy": a.get("title") or a.get("detectionSource") or "M365-DLP",
        "severity": a.get("severity") or "medium",
        "url": a.get("alertWebUrl") or "m365-alert:%s" % a.get("id"),
        "vendor": "m365",
    }
    mails: dict[str, dict] = {}
    for e in evidence:
        if kind(e) != "analyzedMessageEvidence":
            continue
        key = str(e.get("internetMessageId") or e.get("networkMessageId") or len(mails))
        mail = mails.setdefault(key, {"to": [], "block": False, "quarantine": False,
                                      "intra": False, "sender": "", "subject": "",
                                      "id": str(e.get("internetMessageId") or "")})
        to = str(e.get("recipientEmailAddress") or "").strip()
        if to and to not in mail["to"]:
            mail["to"].append(to)
        for side in ("p2Sender", "p1Sender"):  # header From first
            who = e.get(side) if isinstance(e.get(side), dict) else {}
            mail["sender"] = mail["sender"] or str(who.get("emailAddress") or "")
        mail["subject"] = mail["subject"] or str(e.get("subject") or "")
        mail["intra"] |= e.get("antiSpamDirection") == "intraorg"
        mail["quarantine"] |= e.get("deliveryLocation") == "quarantine"
        mail["block"] |= (e.get("deliveryAction") == "blocked"
                          or e.get("remediationStatus") in ("blocked", "prevented"))
    # recommendedActions is advice for the analyst, not what happened
    if not mails:
        done = any(e.get("remediationStatus") in ("blocked", "prevented") for e in evidence)
        return [{**base, "sender": account, "recipient": "", "message_id": "", "subject": "",
                 "action": "block" if done else "report", "external": True}]
    out = []
    for mail in mails.values():
        sender = mail["sender"] or account
        out.append({
            **base, "sender": sender, "recipient": ",".join(mail["to"]),
            "message_id": mail["id"], "subject": mail["subject"],
            "action": ("quarantine" if mail["quarantine"] else
                       "block" if mail["block"] else "report"),
            "external": not mail["intra"] and _outside(sender, mail["to"])})
    return out


def _google_map(a: dict) -> list[dict]:
    """Alert Center alert: DlpRuleViolation, MailPhishing and the like, or any
    other type with only its name."""
    data = a.get("data") if isinstance(a.get("data"), dict) else {}
    meta = a.get("metadata") if isinstance(a.get("metadata"), dict) else {}
    kind = str(a.get("type") or "Google-DLP")
    base = {
        "policy": kind, "action": "report", "severity": meta.get("severity") or "medium",
        "sender": "", "recipient": "", "message_id": "", "subject": "", "external": True,
        "url": "google-alert:%s" % a.get("alertId"),
        "vendor": "google",
    }
    info = data.get("ruleViolationInfo")
    if isinstance(info, dict):
        rule = info.get("ruleInfo") or {}
        res = info.get("resourceInfo") or {}
        to = [str(x) for x in info.get("recipients") or []]
        sender = str(info.get("triggeringUserEmail") or "")
        acts = " ".join(str(x) for x in info.get("triggeredActionTypes") or [])
        blocked = "_BLOCK_" in acts or info.get("eventType") in (
            "ACCESS_BLOCKED", "SHARING_BLOCKED")
        found = []
        for m in _dicts(info.get("matchInfo")):
            name = ((m.get("predefinedDetector") or {}).get("detectorName")
                    or (m.get("userDefinedDetector") or {}).get("displayName"))
            if name and name not in found:
                found.append(str(name))
        return [{**base, "policy": ("%s %s" % (kind, rule.get("displayName") or "")).strip(),
                 "action": "quarantine" if "QUARANTINE" in acts else
                           "block" if blocked else "report",
                 "sender": sender, "recipient": ",".join(to),
                 "message_id": res.get("messageId") or "",
                 "subject": res.get("resourceTitle") or "",
                 "data_class": ",".join(found), "external": _outside(sender, to)}]
    mails = _dicts(data.get("messages"))
    if mails:
        sender = str((data.get("maliciousEntity") or {}).get("fromHeader") or "")
        return [{**base, "sender": sender, "recipient": m.get("recipient") or "",
                 "message_id": m.get("messageId") or "", "subject": m.get("subjectText") or ""}
                for m in mails]
    return [base]


# ── pengambilan alert ─────────────────────────────────────────────────────
# per vendor: address, token, query for one time window, field names
_SOURCES = {
    "m365": {
        "url": lambda: GRAPH, "token": lambda *a: _m365_token(*a), "map": _m365_map,
        "params": lambda lo, hi: {"$top": PAGE, "$filter": (
            "createdDateTime ge %s and createdDateTime lt %s" % (lo, hi))},
        "rows": "value", "id": "id", "created": "createdDateTime",
    },
    "google": {
        "url": lambda: GOOGLE, "token": lambda *a: _google_token(*a), "map": _google_map,
        "params": lambda lo, hi: {"pageSize": PAGE, "filter": (
            'createTime >= "%s" AND createTime < "%s"' % (lo, hi))},
        "rows": "alerts", "id": "alertId", "created": "createTime",
    },
}


def _window(cid: int, cfg: dict, kind: str, lo: float, hi: float) -> tuple[list[dict], bool]:
    """All alerts created in [lo, hi), and False when there are too many."""
    src = _SOURCES[kind]
    base = src["url"]()
    first = url = base + "?" + urllib.parse.urlencode(
        src["params"](_iso(lo), _iso(hi)), quote_via=urllib.parse.quote)
    rows: list[dict] = []
    for _ in range(MAX_PAGES):
        out = _get(cid, cfg, src["token"], url)
        rows += _dicts(out.get(src["rows"]))
        if out.get("@odata.nextLink"):
            url = str(out["@odata.nextLink"])
            if urllib.parse.urlsplit(url)[:2] != urllib.parse.urlsplit(base)[:2]:
                raise ConnectorError("nextLink menuju host lain")  # it would get the token
        elif out.get("nextPageToken"):
            url = first + "&" + urllib.parse.urlencode({"pageToken": out["nextPageToken"]})
        else:
            return rows, True
    return rows, False


def _ingest(channel: str, evs: list, actor: str, tenant: str) -> dict:
    """dlp.ingest without its batch limit."""
    total: dict = {}
    for i in range(0, max(1, len(evs)), dlp.INGEST_BATCH_CAP):
        out = dlp.ingest(channel, evs[i:i + dlp.INGEST_BATCH_CAP], actor=actor, tenant=tenant)
        for k, v in out.items():
            same = k in total and k != "batch_cap" and not isinstance(v, (bool, str))
            total[k] = total[k] + v if same else v
    return total


def _map(kind: str, alert: dict, name: str) -> list[dict]:
    try:
        return _SOURCES[kind]["map"](alert)
    except Exception as exc:  # one odd alert must not block all later ones
        aid = str(alert.get(_SOURCES[kind]["id"]) or "")[:80]
        events.audit("connector:%s" % name, "DLP_CONNECTOR_FORMAT",
                     "%s: %s" % (aid, type(exc).__name__))
        return [{"policy": str(alert.get("title") or alert.get("type") or kind),
                 "action": "report", "url": "%s-alert:%s" % (kind, aid), "vendor": kind}]


def _store(conn: dict, batch: list[tuple]) -> dict:
    """Ingest (created, id, alert) rows, oldest first, then save the cursor."""
    cid, now = int(conn["id"]), time.time()
    with events.db(write=True) as c:
        # kept when the ingest below fails: the retry then uses the same time, so
        # dlp.ingest recognises what it had already stored
        c.executemany("INSERT OR IGNORE INTO dlp_connector_seen"
                      "(connector_id,alert_id,created,first_seen) VALUES(?,?,?,?)",
                      [(cid, aid, created, now) for created, aid, _ in batch])
        seen = {r["alert_id"]: r for r in c.execute(
            "SELECT alert_id,first_seen,done FROM dlp_connector_seen WHERE connector_id=? "
            "AND alert_id IN (%s)" % ",".join("?" * len(batch)),
            [cid, *(aid for _, aid, _ in batch)]).fetchall()}
    evs = []
    for _, aid, alert in batch:
        if seen[aid]["done"]:
            continue
        first = float(seen[aid]["first_seen"])
        # dlp.ingest dedupes per 6 hours; only then the older time is needed
        ts = now if first // 21600 == now // 21600 else first
        evs += [{**ev, "ts": ts} for ev in _map(conn["kind"], alert, conn["name"])]
    out = _ingest("email", evs, "connector:%s" % conn["name"],
                  conn.get("tenant_id") or "default") if evs else {}
    with events.db() as c:
        c.executemany("UPDATE dlp_connector_seen SET done=1 WHERE connector_id=? AND alert_id=?",
                      [(cid, aid) for _, aid, _ in batch])
        _save_cursor(c, conn, batch[-1][0])
    return {"fetched": sum(not seen[aid]["done"] for _, aid, _ in batch),
            **{k: v for k, v in out.items() if isinstance(v, (int, list))
               and k not in ("ok", "received", "batch_cap", "truncated")}}


def _save_cursor(c, conn: dict, ts: float) -> None:
    if ts > _epoch(conn["cursor"]):
        # a part of a second is dropped: that second is read again, not skipped
        conn["cursor"] = _iso(ts)
        c.execute("UPDATE dlp_connectors SET cursor=? WHERE id=?",
                  (conn["cursor"], int(conn["id"])))
    # rows before the overlap are not fetched again
    c.execute("DELETE FROM dlp_connector_seen WHERE connector_id=? AND created<?",
              (int(conn["id"]), _epoch(conn["cursor"]) - OVERLAP - 1))


def _fetch_and_store(conn: dict, cfg: dict) -> dict:
    cid, src, now = int(conn["id"]), _SOURCES[conn["kind"]], time.time()
    start = conn.get("start_at")
    if start is None:
        # first poll of a new connector, or of one made by an older version: it
        # has no list of stored alerts, so nothing before its cursor is read
        start = max(_epoch(conn.get("cursor")), now - FIRST_RUN)
        conn["cursor"] = _iso(start)
        with events.db() as c:
            c.execute("UPDATE dlp_connectors SET start_at=?, cursor=? WHERE id=?",
                      (start, conn["cursor"], cid))
    total = {"fetched": 0, "accepted": 0, "skipped": 0, "duplicates": 0,
             "suppressed": 0, "detections": []}
    end = now + 1  # _iso drops the part of a second
    for _ in range(MAX_WINDOWS):
        lo, hi = max(_epoch(conn["cursor"]) - OVERLAP, start), end
        rows, complete = _window(cid, cfg, conn["kind"], lo, hi)
        while not complete:
            if int(hi) - int(lo) <= 1:
                raise ConnectorError("terlalu banyak alert dalam satu detik")
            hi = float(int(lo) + (int(hi) - int(lo)) // 2)
            rows, complete = _window(cid, cfg, conn["kind"], lo, hi)
        alerts = {}
        for a in rows:
            aid = str(a.get(src["id"]) or "") or hashlib.sha256(
                json.dumps(a, sort_keys=True).encode()).hexdigest()
            created = _epoch(a.get(src["created"]))
            if not created or created > start:
                alerts[aid] = (created or lo, aid, a)
        ordered = sorted(alerts.values(), key=lambda r: r[:2])
        for i in range(0, len(ordered), ALERT_BATCH):
            for k, v in _store(conn, ordered[i:i + ALERT_BATCH]).items():
                total[k] = total.get(k, [] if isinstance(v, list) else 0) + v
        if hi == end:
            break
        # everything before hi is stored, even when that was nothing; the overlap
        # is added so that the next window really starts at hi
        with events.db() as c:
            _save_cursor(c, conn, hi + OVERLAP)
    return total


def test_connector(cid: int, tenant: str | None = None) -> dict:
    conn = get_connector(cid, tenant)
    if not conn:
        raise ValueError("konektor tidak ditemukan")
    kind, cfg = conn["kind"], conn.get("config") or {}
    if kind == "m365":
        _get(cid, cfg, _m365_token, GRAPH + "?$top=1")
        detail = "M365 Graph alerts_v2 OK"
    elif kind == "google":
        _get(cid, cfg, _google_token, GOOGLE + "?pageSize=1")
        detail = "Google Alert Center OK"
    else:
        detail = "webhook siap; secret HMAC terpasang"
    _mark(cid, "ok")
    return {"ok": True, "detail": detail}


def _mark(cid: int, status: str, error: str = "") -> None:
    with events.db() as c:
        c.execute("UPDATE dlp_connectors SET last_run=?, last_status=?, "
                  "last_error=? WHERE id=?",
                  (time.time(), status, str(error or "")[:600], int(cid)))


def poll_connector(cid: int, tenant: str | None = None) -> dict:
    lock = _lock(cid)
    if not lock.acquire(blocking=False):  # scheduler and the poll button
        raise ValueError("poll konektor ini masih berjalan")
    try:
        conn = get_connector(cid, tenant)
        if not conn:
            raise ValueError("konektor tidak ditemukan")
        if conn["kind"] == "casb_webhook":
            return {"ok": True, "accepted": 0, "skipped": 0,
                    "detail": "casb_webhook menerima push, bukan poll"}
        try:
            out = _fetch_and_store(conn, conn.get("config") or {})
        except Exception as e:
            _mark(cid, "error", "%s: %s" % (type(e).__name__, str(e)))
            raise
        _mark(cid, "ok")
        return {"ok": True, **out}
    finally:
        lock.release()


def poll_all(force: bool = False) -> dict:
    return {"ok": True, "connectors": [_poll_counted(c["id"]) for c in _due(force)]}


def _due(force: bool = False) -> list[dict]:
    """Connectors to poll now, the one that waited longest first. Every failure in a
    row doubles the pause, up to an hour."""
    now, out = time.time(), []
    for conn in list_connectors():  # poll_connector opens the secrets itself
        if not conn.get("enabled") or conn.get("kind") == "casb_webhook":
            continue
        try:
            interval = max(30, int((conn.get("config") or {}).get("interval") or 300))
        except (TypeError, ValueError):
            interval = 300
        pause = max(interval, min(MAX_BACKOFF, interval * 2 ** min(_FAILS.get(conn["id"], 0), 10)))
        if force or not conn.get("last_run") or now - float(conn["last_run"]) >= pause:
            out.append(conn)
    return sorted(out, key=lambda c: float(c.get("last_run") or 0))


def _poll_counted(cid: int) -> dict:
    try:
        out = {"id": cid, **poll_connector(cid, None)}
        _FAILS.pop(cid, None)
        return out
    except Exception as e:
        _FAILS[cid] = _FAILS.get(cid, 0) + 1
        return {"id": cid, "ok": False, "detail": "%s: %s" % (type(e).__name__, str(e)[:300])}


def _poll_in_background(cid: int) -> None:
    try:
        _poll_counted(cid)
    finally:
        with _LOCKS_GUARD:
            _POLLING.discard(cid)


def scheduler_tick() -> dict:
    global _NEXT_CLEANUP
    if time.time() >= _NEXT_CLEANUP:  # dlp only does this at startup
        _NEXT_CLEANUP = time.time() + 86400
        dlp._cleanup_seen()
    started = []
    for conn in _due():  # M20: a slow provider must not hold up hunts and the rest
        cid = int(conn["id"])
        with _LOCKS_GUARD:
            if cid in _POLLING:
                continue
            if len(_POLLING) >= MAX_POLLS:
                break  # first in line at the next tick
            _POLLING.add(cid)
        # daemon: a poll cut off by a restart is repeated from its cursor
        threading.Thread(target=_poll_in_background, args=(cid,), daemon=True,
                         name="dlp-connector-%d" % cid).start()
        started.append(cid)
    return {"ok": True, "started": started}


# ── webhook CASB ──────────────────────────────────────────────────────────
def webhook_ingest(cid: int, raw: bytes, signature: str,
                   tenant: str | None = None, timestamp: str = "") -> dict:
    """The signature covers the raw body, or "<timestamp>." + body when the
    sender also sends a timestamp. Raises WebhookRefused without a reason."""
    try:
        conn = get_connector(cid, tenant)
    except ValueError:  # its secret cannot be opened
        raise WebhookRefused()
    cfg = (conn or {}).get("config") or {}
    secret = str(cfg.get("secret") or "")
    stamp = str(timestamp or "").strip()
    digest = hmac.new(secret.encode(), (stamp + ".").encode() + raw if stamp else raw,
                      hashlib.sha256).hexdigest()
    valid = hmac.compare_digest(("sha256=" + digest).encode(),
                                str(signature or "").strip().encode("utf-8", "replace"))
    if not (valid and conn and secret and conn.get("enabled")
            and conn.get("kind") == "casb_webhook"):
        raise WebhookRefused()
    now = time.time()
    if stamp:
        if not re.fullmatch(r"[0-9]{1,12}", stamp) or abs(now - int(stamp)) > WEBHOOK_SKEW:
            # only for the owner of the secret, on the dashboard
            _mark(cid, "error", "X-Cakra-Timestamp di luar toleransi %d detik" % WEBHOOK_SKEW)
            raise WebhookRefused()
    elif cfg.get("require_timestamp"):
        _mark(cid, "error", "X-Cakra-Timestamp wajib")
        raise WebhookRefused()
    try:
        payload = json.loads(raw.decode("utf-8", "replace") or "{}")
    except (ValueError, RecursionError):
        raise ValueError("body webhook bukan JSON")
    evs = payload
    if isinstance(payload, dict):
        evs = payload.get("events") or [payload]
    if not isinstance(evs, list):
        raise ValueError("events harus berupa list")
    key = "webhook:" + digest
    with _lock(cid):  # two copies at the same moment
        with events.db() as c:
            c.execute("DELETE FROM dlp_connector_seen WHERE connector_id=? AND first_seen<?",
                      (int(cid), now - WEBHOOK_REPLAY))
            replay = c.execute("SELECT 1 FROM dlp_connector_seen WHERE connector_id=? "
                               "AND alert_id=?", (int(cid), key)).fetchone()
        if replay:  # 200: a sender that missed the first answer must stop retrying
            return {"ok": True, "accepted": 0, "duplicates": len(evs), "replay": True}
        out = _ingest(str(cfg.get("channel") or "web"), evs, "webhook:%s" % conn["name"],
                      conn.get("tenant_id") or "default")
        with events.db() as c:
            c.execute("INSERT OR IGNORE INTO dlp_connector_seen"
                      "(connector_id,alert_id,created,first_seen,done) VALUES(?,?,?,?,1)",
                      (int(cid), key, now, now))
    _mark(cid, "ok")
    return {"ok": True, **out}
