"""Deception murah: honeytoken credential + canary file.

Tidak ada penggunaan sah untuk umpan, jadi setiap sentuhan adalah sinyal kuat.
Canary file demo dibuat di DATA_DIR, bukan di /etc, supaya tidak menyentuh host.
"""
from __future__ import annotations

import os
import secrets
import time

from . import detect, events


def _canary_path() -> str:
    return os.path.join(events.DATA_DIR, "canary.txt")


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS deception_tokens(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, value TEXT,
              note TEXT, active INTEGER DEFAULT 1, hits INTEGER DEFAULT 0,
              last_hit REAL);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_deception_value ON deception_tokens(kind, value);
            """
        )
        n = c.execute("SELECT COUNT(*) n FROM deception_tokens").fetchone()["n"]
    if not n:
        add_token("honeytoken_user", "svc-backup", "akun umpan untuk akses backup")
        add_token("canary_path", _canary_path(), "file umpan; tidak boleh dibaca proses apa pun")
    try:
        path = _canary_path()
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("CAKRA-CANARY %s\n" % secrets.token_hex(16))
    except OSError:
        pass


def add_token(kind: str, value: str, note: str = "", actor: str = "operator") -> dict:
    kind = str(kind or "").strip().lower()
    if kind not in ("honeytoken_user", "canary_path"):
        raise ValueError("jenis deception tidak valid")
    value = str(value or "").strip()
    if not value or len(value) > 512:
        raise ValueError("nilai deception kosong/terlalu panjang")
    with events.db() as c:
        c.execute(
            "INSERT INTO deception_tokens(ts,kind,value,note,active) VALUES(?,?,?,?,1) "
            "ON CONFLICT(kind,value) DO UPDATE SET note=excluded.note, active=1",
            (time.time(), kind, value, str(note or "")[:300]))
    events.audit(actor, "DECEPTION_ADD", "%s=%s" % (kind, value[:80]))
    return {"ok": True, "kind": kind, "value": value}


def list_tokens() -> list[dict]:
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM deception_tokens ORDER BY id ASC").fetchall()]


def delete_token(token_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM deception_tokens WHERE id=?", (int(token_id),))
    events.audit(actor, "DECEPTION_DEL", "#%d" % int(token_id))
    return {"ok": True}


def state() -> dict:
    rows = list_tokens()
    return {"tokens": rows, "active": sum(1 for r in rows if r["active"]),
            "hits": sum(int(r.get("hits") or 0) for r in rows),
            "canary": _canary_path()}


def _hit(token_id: int, now: float) -> None:
    with events.db() as c:
        c.execute("UPDATE deception_tokens SET hits=COALESCE(hits,0)+1, last_hit=? WHERE id=?",
                  (now, int(token_id)))


def inspect(rows: list[dict], now: float | None = None,
            tenant: str = "default") -> list[dict]:
    """Dipanggil siem.ingest setelah event disimpan."""
    from . import siem
    now = time.time() if now is None else float(now)
    tokens = [r for r in list_tokens() if r["active"]]
    users = {r["value"]: r for r in tokens if r["kind"] == "honeytoken_user"}
    paths = {r["value"]: r for r in tokens if r["kind"] == "canary_path"}
    out = []
    for ev in rows or []:
        kind = str(ev.get("type") or "").lower()
        user = str(ev.get("user") or "").strip()
        path = str(ev.get("path") or "").strip()
        if kind == "auth" and user in users:
            tok = users[user]
            det = detect._det("DECEPTION-002", user, {
                "user": user, "src_ip": ev.get("src_ip") or "",
                "service": ev.get("service") or "", "token_id": tok["id"],
            }, ts=float(ev.get("ts") or now), severity="high", confidence=0.99)
            if siem.store_detection(det, source="deception", tenant=tenant):
                _hit(tok["id"], now)
                out.append(det)
        if path and path in paths and kind in ("fim", "file", "deception"):
            tok = paths[path]
            det = detect._det("DECEPTION-001", path, {
                "path": path, "change": ev.get("change") or "access",
                "process": ev.get("process") or "", "user": ev.get("user") or "",
                "host": ev.get("host") or "", "token_id": tok["id"],
            }, ts=float(ev.get("ts") or now), severity="high", confidence=0.99)
            if siem.store_detection(det, source="deception", tenant=tenant):
                _hit(tok["id"], now)
                out.append(det)
    return out
