from __future__ import annotations

import os
import ssl
import time

from . import events

_UAC_DISABLE = 0x0002


def _env(name: str, default: str = "") -> str:
    return str(os.environ.get(name, default) or "").strip()


def _cfg() -> dict:
    return {
        "url": _env("GARUDA_LDAP_URL"),
        "bind_dn": _env("GARUDA_LDAP_BIND_DN"),
        "bind_password": _env("GARUDA_LDAP_BIND_PASSWORD"),
        "base_dn": _env("GARUDA_LDAP_BASE_DN"),
        "user_attr": _env("GARUDA_LDAP_USER_ATTR", "sAMAccountName") or "sAMAccountName",
        "starttls": _env("GARUDA_LDAP_STARTTLS", "0") in ("1", "true", "yes"),
        "ca_cert": _env("GARUDA_LDAP_CA_CERT"),
        "insecure": _env("GARUDA_LDAP_INSECURE", "0") in ("1", "true", "yes"),
        "dry_run": _env("GARUDA_LDAP_DRY_RUN", "0") in ("1", "true", "yes"),
    }


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS identity_overrides(
              username TEXT PRIMARY KEY, disabled INTEGER, mode TEXT,
              actor TEXT, ts REAL, detail TEXT);
            CREATE TABLE IF NOT EXISTS identity_audit(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT,
              action TEXT, username TEXT, ok INTEGER, detail TEXT);
            """
        )


def _audit(actor: str, action: str, username: str, ok: bool, detail: str) -> None:
    with events.db() as c:
        c.execute("INSERT INTO identity_audit(ts,actor,action,username,ok,detail) "
                  "VALUES(?,?,?,?,?,?)",
                  (time.time(), actor, action, username, 1 if ok else 0, detail[:500]))


def configured() -> bool:
    cfg = _cfg()
    return bool(cfg["url"] and cfg["bind_dn"] and cfg["base_dn"])


def _mode() -> str:
    cfg = _cfg()
    if cfg["dry_run"]:
        return "dry-run"
    return "ldap" if configured() else "dry-run"


def status() -> dict:
    cfg = _cfg()
    with events.db() as c:
        overrides = [dict(r) for r in c.execute(
            "SELECT username,disabled,mode,actor,ts FROM identity_overrides ORDER BY ts DESC LIMIT 100")]
    return {
        "mode": _mode(),
        "configured": configured(),
        "url": cfg["url"],
        "base_dn": cfg["base_dn"],
        "user_attr": cfg["user_attr"],
        "starttls": cfg["starttls"],
        "dry_run": cfg["dry_run"] or not configured(),
        "overrides": overrides,
        "override_count": len(overrides),
    }


def _server():
    from ldap3 import Server, Tls, ALL
    cfg = _cfg()
    use_ssl = cfg["url"].lower().startswith("ldaps://")
    if cfg["ca_cert"]:
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=cfg["ca_cert"])
    elif cfg["insecure"]:
        tls = Tls(validate=ssl.CERT_NONE)
    else:
        tls = Tls(validate=ssl.CERT_REQUIRED)
    return Server(cfg["url"], use_ssl=use_ssl, tls=tls, get_info=ALL, connect_timeout=8)


def _bind(user: str | None = None, password: str | None = None):
    from ldap3 import Connection
    cfg = _cfg()
    conn = Connection(_server(), user=user or cfg["bind_dn"],
                      password=password if password is not None else cfg["bind_password"],
                      auto_bind=False, receive_timeout=10, raise_exceptions=False)
    if not conn.open():
        raise RuntimeError("koneksi LDAP gagal: %s" % (conn.last_error or "unknown"))
    if cfg["starttls"] and not cfg["url"].lower().startswith("ldaps://"):
        if not conn.start_tls():
            conn.unbind()
            raise RuntimeError("STARTTLS gagal: %s" % (conn.last_error or "unknown"))
    if not conn.bind():
        err = conn.last_error or "bind ditolak"
        conn.unbind()
        raise RuntimeError("bind LDAP gagal: %s" % err)
    return conn


def _bind_safe():
    """Ubah kegagalan koneksi/bind menjadi ValueError agar API menjawab 400
    dengan pesan yang bisa ditindaklanjuti, bukan 500 tanpa konteks."""
    try:
        return _bind()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("LDAP tidak tersedia: %s" % str(exc)[:200])


def _find(conn, username: str):
    from ldap3.utils.conv import escape_filter_chars
    cfg = _cfg()
    filt = "(&(objectClass=person)(%s=%s))" % (cfg["user_attr"], escape_filter_chars(username))
    ok = conn.search(cfg["base_dn"], filt,
                     attributes=["cn", "displayName", "mail", "userAccountControl",
                                 "distinguishedName", "sAMAccountName"],
                     size_limit=2)
    if not ok or not conn.entries:
        return None
    entry = conn.entries[0]
    return {
        "dn": str(entry.entry_dn),
        "username": str(entry.sAMAccountName) if "sAMAccountName" in entry else username,
        "name": str(entry.displayName or entry.cn or username),
        "mail": str(entry.mail) if "mail" in entry else "",
        "uac": int(entry.userAccountControl.value or 0) if "userAccountControl" in entry else None,
    }


def lookup(username: str, actor: str = "operator") -> dict:
    username = str(username or "").strip()
    if not username:
        raise ValueError("username kosong")
    if _mode() == "dry-run":
        with events.db() as c:
            row = c.execute("SELECT disabled FROM identity_overrides WHERE username=?",
                            (username,)).fetchone()
        _audit(actor, "LOOKUP", username, True, "dry-run")
        return {"ok": True, "mode": "dry-run", "username": username,
                "disabled": bool(row and row["disabled"]), "source": "local-override"}
    conn = _bind_safe()
    try:
        found = _find(conn, username)
    finally:
        conn.unbind()
    if not found:
        _audit(actor, "LOOKUP", username, False, "not found")
        return {"ok": False, "mode": "ldap", "username": username, "error": "user tidak ditemukan"}
    found["disabled"] = bool((found.get("uac") or 0) & _UAC_DISABLE)
    _audit(actor, "LOOKUP", username, True, found["dn"])
    return {"ok": True, "mode": "ldap", **found}


def authenticate(username: str, password: str) -> dict:
    username = str(username or "").strip()
    if not username or not password:
        return {"ok": False, "error": "username/password kosong"}
    if _mode() == "dry-run":
        return {"ok": False, "mode": "dry-run", "error": "LDAP belum dikonfigurasi"}
    conn = _bind_safe()
    try:
        found = _find(conn, username)
    finally:
        conn.unbind()
    if not found:
        return {"ok": False, "mode": "ldap", "error": "user tidak ditemukan"}
    user_conn = _bind_safe(user=found["dn"], password=str(password))
    user_conn.unbind()
    _audit("ldap", "AUTHENTICATE", username, True, found["dn"])
    return {"ok": True, "mode": "ldap", "dn": found["dn"]}


def set_disabled(username: str, disabled: bool, actor: str = "operator") -> dict:
    username = str(username or "").strip()
    if not username:
        raise ValueError("username kosong")
    mode = _mode()
    if mode == "dry-run":
        with events.db() as c:
            c.execute(
                "INSERT INTO identity_overrides(username,disabled,mode,actor,ts,detail) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET "
                "disabled=excluded.disabled, mode=excluded.mode, actor=excluded.actor, "
                "ts=excluded.ts, detail=excluded.detail",
                (username, 1 if disabled else 0, mode, actor, time.time(),
                 "dry-run: perubahan dicatat lokal, AD tidak disentuh"))
        _audit(actor, "DISABLE" if disabled else "ENABLE", username, True, "dry-run")
        return {"ok": True, "mode": mode, "username": username, "disabled": bool(disabled),
                "detail": "dry-run: override lokal disimpan"}

    from ldap3 import MODIFY_REPLACE
    conn = _bind_safe()
    try:
        found = _find(conn, username)
        if not found:
            raise RuntimeError("user tidak ditemukan")
        if found.get("uac") is None:
            raise RuntimeError("userAccountControl tidak tersedia")
        uac = int(found["uac"])
        new_uac = (uac | _UAC_DISABLE) if disabled else (uac & ~_UAC_DISABLE)
        if not conn.modify(found["dn"], {"userAccountControl": [(MODIFY_REPLACE, [new_uac])]}):
            raise RuntimeError("modify ditolak: %s" % (conn.result.get("description") or "unknown"))
        verified = _find(conn, username)
        actual = bool((int(verified.get("uac") or 0) & _UAC_DISABLE)) if verified else None
        if actual != bool(disabled):
            raise RuntimeError("verifikasi gagal: status AD tidak berubah")
    finally:
        conn.unbind()
    _audit(actor, "DISABLE" if disabled else "ENABLE", username, True, found["dn"])
    return {"ok": True, "mode": "ldap", "username": username, "dn": found["dn"],
            "disabled": bool(disabled), "uac": new_uac}


def history(limit: int = 100) -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM identity_audit ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()]
