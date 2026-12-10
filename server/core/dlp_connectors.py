"""Konektor DLP native: M365, Google Workspace, dan webhook CASB.

Prinsip:
  - Kredensial disimpan di config_json; API hanya mengembalikan versi bertopeng.
  - HTTP dilakukan di luar lock database. Tidak ada lock yang dipegang saat I/O.
  - Setiap konektor punya cursor sendiri; poll tidak mengulang alert yang sama.
  - Webhook CASB diverifikasi HMAC-SHA256 sebelum menyentuh pipeline DLP.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from . import dlp, events, tenancy

KINDS = ("m365", "google", "casb_webhook")
_SECRET_KEYS = ("client_secret", "refresh_token", "secret", "password",
                "private_key", "access_token", "credentials_json",
                "service_account", "token", "api_key")
_TOKEN_CACHE: dict[int, dict] = {}


class ConnectorError(Exception):
    pass


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_connectors(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, name TEXT,
              kind TEXT, config_json TEXT, enabled INTEGER DEFAULT 1,
              last_run REAL, last_status TEXT, last_error TEXT, cursor TEXT,
              tenant_id TEXT NOT NULL DEFAULT 'default');
            """
        )
        tenancy.ensure_column(c, "dlp_connectors")


def _mask(cfg: dict) -> dict:
    out = {}
    for k, v in (cfg or {}).items():
        if any(s in str(k).lower() for s in _SECRET_KEYS) and v:
            out[k] = "***"
        else:
            out[k] = v
    return out


def _row(r) -> dict:
    d = dict(r)
    try:
        d["config"] = json.loads(d.pop("config_json", "{}") or "{}")
    except ValueError:
        d["config"] = {}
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
            (time.time(), name, kind, json.dumps(cfg, ensure_ascii=False)[:12000],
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
        # Dua mode auth: OAuth refresh-token trio ATAU service account
        # (credentials_json / client_email+private_key).
        has_oauth = all(str(cfg.get(k) or "").strip()
                        for k in ("client_id", "client_secret", "refresh_token"))
        has_sa = bool(str(cfg.get("credentials_json") or "").strip()) or all(
            str(cfg.get(k) or "").strip() for k in ("client_email", "private_key"))
        if not (has_oauth or has_sa):
            raise ValueError(
                "google butuh client_id+client_secret+refresh_token "
                "atau service account (credentials_json / client_email+private_key)")
    elif kind == "casb_webhook":
        if not str(cfg.get("secret") or "").strip():
            raise ValueError("casb_webhook butuh secret HMAC")


def get_connector(cid: int, tenant: str | None = None,
                  mask: bool = False) -> dict | None:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        r = c.execute("SELECT * FROM dlp_connectors WHERE id=?%s" % w,
                      [int(cid), *args]).fetchone()
        if not r:
            return None
        d = _row(r)
        if mask:
            d["config"] = _mask(d.get("config") or {})
        return d


def list_connectors(tenant: str | None = None, mask: bool = True) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        out = [_row(r) for r in c.execute(
            "SELECT * FROM dlp_connectors WHERE 1=1%s ORDER BY id DESC LIMIT 100" % w,
            args).fetchall()]
    if mask:
        for d in out:
            d["config"] = _mask(d.get("config") or {})
    return out


def delete_connector(cid: int, actor: str = "operator",
                     tenant: str | None = None) -> dict:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        c.execute("DELETE FROM dlp_connectors WHERE id=?%s" % w, [int(cid), *args])
    _TOKEN_CACHE.pop(int(cid), None)
    events.audit(actor, "DLP_CONNECTOR_DEL", "#%d" % int(cid))
    return {"ok": True}


def _http_json(url: str, method: str = "GET", headers: dict | None = None,
               body: bytes | None = None, timeout: int = 25) -> dict:
    req = urllib.request.Request(url, data=body, method=method,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(2_000_000)
            return json.loads(raw.decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as e:
        detail = e.read(2000).decode("utf-8", "replace")
        raise ConnectorError("HTTP %s: %s" % (e.code, detail[:400]))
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


def _m365_events(cid: int, cfg: dict, cursor: str) -> tuple[list[dict], str]:
    token = _m365_token(cid, cfg)
    url = "https://graph.microsoft.com/v1.0/security/alerts_v2?$top=50"
    if cursor:
        url += "&$filter=" + urllib.parse.quote(
            "createdDateTime gt %s" % cursor, safe="")
    out = _http_json(url, headers={"Authorization": "Bearer " + token,
                                   "Accept": "application/json"})
    rows = out.get("value") or []
    mapped, newest = [], cursor
    for a in rows:
        evidence = (a.get("evidence") or [{}])[0]
        created = str(a.get("createdDateTime") or "")
        if created and created > newest:
            newest = created
        actions = " ".join(str(x) for x in (a.get("recommendedActions") or [])).lower()
        mapped.append({
            "sender": a.get("actor") or evidence.get("userPrincipalName") or "",
            "recipient": evidence.get("recipient") or evidence.get("recipientEmail") or "",
            "policy": a.get("title") or a.get("detectionSource") or "M365-DLP",
            "action": "block" if "block" in actions else "report",
            "severity": a.get("severity") or "medium",
            "data_class": evidence.get("sensitivityLabel") or evidence.get("classification") or "",
            "message_id": evidence.get("messageId") or evidence.get("internetMessageId") or a.get("id") or "",
            "subject": evidence.get("subject") or "",
            "external": True,
            "ts": created,
            "vendor": "m365",
        })
    return mapped, newest


def _google_events(cid: int, cfg: dict, cursor: str) -> tuple[list[dict], str]:
    token = _google_token(cid, cfg)
    url = "https://alertcenter.googleapis.com/v1/alerts?pageSize=100"
    out = _http_json(url, headers={"Authorization": "Bearer " + token,
                                   "Accept": "application/json"})
    rows = out.get("alerts") or []
    mapped, newest = [], cursor
    for a in rows:
        data = a.get("data") or {}
        meta = a.get("metadata") or {}
        created = str(a.get("createTime") or "")
        if created and created > newest:
            newest = created
        action = str(data.get("action") or "").upper()
        action = {"BLOCK": "block", "QUARANTINE": "quarantine",
                  "WARN": "report", "AUDIT": "report"}.get(action, "report")
        mapped.append({
            "sender": data.get("actorEmail") or "",
            "recipient": ",".join(data.get("recipients") or []),
            "policy": "%s %s" % (a.get("type") or "Google-DLP",
                                 data.get("ruleName") or ""),
            "action": action,
            "severity": meta.get("severity") or "medium",
            "data_class": data.get("sensitiveType") or data.get("detectorName") or "",
            "message_id": data.get("messageId") or a.get("alertId") or "",
            "subject": data.get("subject") or "",
            "external": True,
            "ts": created,
            "vendor": "google",
        })
    return mapped, newest


def test_connector(cid: int, tenant: str | None = None) -> dict:
    conn = get_connector(cid, tenant)
    if not conn:
        raise ValueError("konektor tidak ditemukan")
    kind, cfg = conn["kind"], conn.get("config") or {}
    if kind == "m365":
        token = _m365_token(cid, cfg)
        _http_json("https://graph.microsoft.com/v1.0/security/alerts_v2?$top=1",
                   headers={"Authorization": "Bearer " + token})
        detail = "M365 Graph alerts_v2 OK"
    elif kind == "google":
        token = _google_token(cid, cfg)
        _http_json("https://alertcenter.googleapis.com/v1/alerts?pageSize=1",
                   headers={"Authorization": "Bearer " + token})
        detail = "Google Alert Center OK"
    else:
        detail = "webhook siap; secret HMAC terpasang"
    _mark(cid, "ok", "", conn.get("cursor") or "")
    return {"ok": True, "detail": detail}


def _mark(cid: int, status: str, error: str = "", cursor: str = "") -> None:
    with events.db() as c:
        c.execute("UPDATE dlp_connectors SET last_run=?, last_status=?, "
                  "last_error=?, cursor=? WHERE id=?",
                  (time.time(), status, str(error or "")[:600],
                   str(cursor or "")[:4000], int(cid)))


def poll_connector(cid: int, tenant: str | None = None) -> dict:
    conn = get_connector(cid, tenant)
    if not conn:
        raise ValueError("konektor tidak ditemukan")
    kind, cfg = conn["kind"], conn.get("config") or {}
    if kind == "casb_webhook":
        return {"ok": True, "accepted": 0, "skipped": 0,
                "detail": "casb_webhook menerima push, bukan poll"}
    cursor = str(conn.get("cursor") or "")
    try:
        if kind == "m365":
            evs, new_cursor = _m365_events(cid, cfg, cursor)
        elif kind == "google":
            evs, new_cursor = _google_events(cid, cfg, cursor)
        else:
            evs, new_cursor = [], cursor
        out = dlp.ingest("email", evs, actor="connector:%s" % conn["name"],
                         tenant=conn.get("tenant_id") or "default")
        _mark(cid, "ok", "", new_cursor)
        return {"ok": True, "fetched": len(evs), **out}
    except Exception as e:
        _mark(cid, "error", "%s: %s" % (type(e).__name__, str(e)), cursor)
        raise


def poll_all(force: bool = False) -> dict:
    now = time.time()
    out = []
    for conn in list_connectors(mask=False):
        if not conn.get("enabled"):
            continue
        interval = int((conn.get("config") or {}).get("interval") or 300)
        if not force and conn.get("last_run") and now - float(conn["last_run"]) < interval:
            continue
        if conn.get("kind") == "casb_webhook":
            continue
        try:
            out.append({"id": conn["id"], **poll_connector(conn["id"], None)})
        except Exception as e:
            out.append({"id": conn["id"], "ok": False,
                        "detail": "%s: %s" % (type(e).__name__, str(e)[:300])})
    return {"ok": True, "connectors": out}


def scheduler_tick() -> dict:
    return poll_all(force=False)


def webhook_ingest(cid: int, raw: bytes, signature: str,
                   tenant: str | None = None) -> dict:
    conn = get_connector(cid, tenant)
    if not conn:
        raise ValueError("konektor tidak ditemukan")
    if conn.get("kind") != "casb_webhook":
        raise ValueError("konektor bukan casb_webhook")
    cfg = conn.get("config") or {}
    secret = str(cfg.get("secret") or "").encode()
    expect = "sha256=" + hmac.new(secret, raw, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(expect, signature.strip()):
        raise ValueError("signature HMAC tidak valid")
    try:
        payload = json.loads(raw.decode("utf-8", "replace") or "{}")
    except ValueError:
        raise ValueError("body webhook bukan JSON")
    if isinstance(payload, list):
        evs = payload
    else:
        evs = payload.get("events") or [payload]
    channel = str(cfg.get("channel") or "web")
    out = dlp.ingest(channel, evs, actor="webhook:%s" % conn["name"],
                     tenant=conn.get("tenant_id") or "default")
    _mark(cid, "ok", "", conn.get("cursor") or "")
    return {"ok": True, **out}
