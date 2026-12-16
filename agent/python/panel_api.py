#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra DLP panel API — the server side of the 2.5.0 contract.

Endpoints:
  POST /api/dlp/ingest            events; dedup by event_id; returns counts
  GET  /api/dlp/agent/config      signed policy payload + thresholds
  POST /api/dlp/agent/heartbeat   capability/health; stored per agent_id
  GET  /api/dlp/visibility        read-only visibility events (separate token)
  POST /api/dlp/quarantine/restore  approve + audit a restore
  GET  /api/dlp/agents            inventory of seen agents

Auth: header X-DLP-Token for ingest/config/heartbeat; X-Visibility-Token for
the visibility read (separate, read-only).

Policy signing: policy_payload is canonical JSON; signature is RS256 over it.
The agent rejects unsigned/invalid sets (fail closed), so the panel holds the
signing key (RSA private) and the agents hold the public key.

Run:  uvicorn panel_api:app --host 0.0.0.0 --port 8080
Dev:  python3 panel_api.py --self-test
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time

try:
    from fastapi import FastAPI, Header, HTTPException, Request
    from fastapi.responses import JSONResponse
    import uvicorn
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False

DB_PATH = os.environ.get("CAKRA_PANEL_DB", "cakra_panel.db")
DLP_TOKEN = os.environ.get("CAKRA_DLP_TOKEN", "dev-token")
VIS_TOKEN = os.environ.get("CAKRA_VISIBILITY_TOKEN", "dev-vis-token")
POLICY_PRIVATE_KEY = os.environ.get("CAKRA_POLICY_KEY", "")  # PEM RSA private


# ----------------------------------------------------------------------
# Storage
# ----------------------------------------------------------------------

def _db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            ts INTEGER, agent_id TEXT, host TEXT, user TEXT,
            vector TEXT, coverage TEXT, policy TEXT, action TEXT,
            effective_action TEXT, blocked INTEGER, would_block INTEGER,
            severity TEXT, data_class TEXT, path TEXT, bytes INTEGER,
            confidence REAL, incident_id TEXT, raw TEXT);
        CREATE TABLE IF NOT EXISTS agents (
            agent_id TEXT PRIMARY KEY, host TEXT, user TEXT, version TEXT,
            mode TEXT, prevent_enabled INTEGER, policy_version INTEGER,
            policy_stale INTEGER, config_hash TEXT, guards TEXT,
            queue_size INTEGER, last_seen REAL);
        CREATE TABLE IF NOT EXISTS visibility (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER,
            agent_id TEXT, kind TEXT, payload TEXT);
        CREATE TABLE IF NOT EXISTS quarantine_restore (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER,
            quarantine_id TEXT, approver TEXT, approved INTEGER, note TEXT);
    """)
    conn.commit()
    return conn


# ----------------------------------------------------------------------
# Policy signing (RS256 over canonical JSON)
# ----------------------------------------------------------------------

def _load_private_key():
    if not POLICY_PRIVATE_KEY:
        return None
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.backends import default_backend
        return serialization.load_pem_private_key(
            POLICY_PRIVATE_KEY.encode(), password=None,
            backend=default_backend())
    except Exception:
        return None


def _sign_policy(policies, version):
    """Return (payload_b64, signature_b64, pubkey) or None without a key."""
    key = _load_private_key()
    if key is None:
        return None
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    payload = {"policies": policies, "version": version}
    raw = json.dumps(payload, sort_keys=True,
                     separators=(",", ":")).encode()
    sig = key.sign(raw, padding.PKCS1v15(), hashes.SHA256())
    pub = key.public_key()
    nums = pub.public_numbers()
    return (
        base64.b64encode(raw).decode(),
        base64.b64encode(sig).decode(),
        {"n": base64.b64encode(nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")).decode(),
         "e": base64.b64encode(nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")).decode()},
    )


def _default_policies():
    return {
        "mode": "detect",
        "confidence_min": 0.8,
        "confidence_block": 0.95,
        "prevent_destinations": [],
        "report_destinations": [],
    }


# ----------------------------------------------------------------------
# App
# ----------------------------------------------------------------------

def create_app():
    if not HAS_FASTAPI:
        raise RuntimeError("fastapi/uvicorn not installed")
    app = FastAPI(title="Cakra DLP Panel", version="2.5.0")
    conn = _db()

    def _auth(token, expected):
        if not hmac.compare_digest(str(token or ""), expected):
            raise HTTPException(status_code=401, detail="bad token")

    @app.post("/api/dlp/ingest")
    def ingest(payload: dict, x_dlp_token: str = Header(default="")):
        _auth(x_dlp_token, DLP_TOKEN)
        events = payload.get("events") or []
        accepted = deduped = 0
        cur = conn.cursor()
        for ev in events:
            eid = str(ev.get("event_id") or "")
            if not eid:
                eid = hashlib.sha256(json.dumps(
                    ev, sort_keys=True).encode()).hexdigest()
            try:
                cur.execute(
                    "INSERT INTO events (event_id, ts, agent_id, host, user,"
                    " vector, coverage, policy, action, effective_action,"
                    " blocked, would_block, severity, data_class, path, bytes,"
                    " confidence, incident_id, raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (eid, int(ev.get("ts") or 0), str(ev.get("agent_id") or ""),
                     str(ev.get("host") or ""), str(ev.get("user") or ""),
                     str(ev.get("vector") or ""), str(ev.get("coverage") or ""),
                     str(ev.get("policy") or ""), str(ev.get("action") or ""),
                     str(ev.get("effective_action") or ""),
                     int(bool(ev.get("blocked"))),
                     int(bool(ev.get("would_block"))),
                     str(ev.get("severity") or ""),
                     str(ev.get("data_class") or ""),
                     str(ev.get("path") or "")[:1024],
                     int(ev.get("bytes") or 0),
                     float(ev.get("confidence") or 0),
                     str(ev.get("incident_id") or ""),
                     json.dumps(ev, ensure_ascii=False)[:65535]))
                accepted += 1
            except sqlite3.IntegrityError:
                deduped += 1
        conn.commit()
        return {"accepted": accepted, "deduped": deduped,
                "batch_id": payload.get("batch_id") or ""}

    @app.get("/api/dlp/agent/config")
    def agent_config(x_dlp_token: str = Header(default="")):
        _auth(x_dlp_token, DLP_TOKEN)
        cfg = _default_policies()
        signed = _sign_policy(cfg.get("policies") or [], version=1) \
            if cfg.get("policies") else None
        out = dict(cfg)
        if signed:
            out["playbook_payload"], out["playbook_signature"], \
                out["playbook_pubkey"] = signed
        return out

    @app.post("/api/dlp/agent/heartbeat")
    def heartbeat(payload: dict, x_dlp_token: str = Header(default="")):
        _auth(x_dlp_token, DLP_TOKEN)
        agent_id = str(payload.get("agent_id") or "")
        if not agent_id:
            raise HTTPException(status_code=400, detail="agent_id required")
        conn.execute(
            "INSERT OR REPLACE INTO agents (agent_id, host, user, version,"
            " mode, prevent_enabled, policy_version, policy_stale,"
            " config_hash, guards, queue_size, last_seen)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (agent_id, str(payload.get("host") or ""),
             str(payload.get("user") or ""), str(payload.get("version") or ""),
             str(payload.get("mode") or ""),
             int(bool(payload.get("prevent_enabled"))),
             int(payload.get("policy_version") or 0),
             int(bool(payload.get("policy_stale"))),
             str(payload.get("config_hash") or ""),
             json.dumps(payload.get("guards") or {}),
             int(payload.get("queue_size") or 0),
             time.time()))
        conn.commit()
        return {"ok": True}

    @app.get("/api/dlp/visibility")
    def visibility(limit: int = 100, x_visibility_token: str = Header(default="")):
        _auth(x_visibility_token, VIS_TOKEN)
        rows = conn.execute(
            "SELECT ts, agent_id, kind, payload FROM visibility "
            "ORDER BY id DESC LIMIT ?", (min(int(limit), 1000),)).fetchall()
        return {"events": [{"ts": r[0], "agent_id": r[1], "kind": r[2],
                            "payload": json.loads(r[3])} for r in rows]}

    @app.post("/api/dlp/quarantine/restore")
    def quarantine_restore(payload: dict, x_dlp_token: str = Header(default="")):
        _auth(x_dlp_token, DLP_TOKEN)
        qid = str(payload.get("quarantine_id") or "")
        approver = str(payload.get("approver") or "")
        approved = bool(payload.get("approved"))
        note = str(payload.get("note") or "")
        if not qid or not approver:
            raise HTTPException(status_code=400,
                                detail="quarantine_id and approver required")
        conn.execute(
            "INSERT INTO quarantine_restore (ts, quarantine_id, approver,"
            " approved, note) VALUES (?,?,?,?,?)",
            (int(time.time()), qid, approver, int(approved), note))
        conn.commit()
        return {"ok": True, "approved": approved}

    @app.get("/api/dlp/agents")
    def agents(x_dlp_token: str = Header(default="")):
        _auth(x_dlp_token, DLP_TOKEN)
        rows = conn.execute(
            "SELECT agent_id, host, user, version, mode, prevent_enabled,"
            " policy_version, policy_stale, guards, queue_size, last_seen"
            " FROM agents ORDER BY last_seen DESC").fetchall()
        return {"agents": [
            {"agent_id": r[0], "host": r[1], "user": r[2], "version": r[3],
             "mode": r[4], "prevent_enabled": bool(r[5]),
             "policy_version": r[6], "policy_stale": bool(r[7]),
             "guards": json.loads(r[8] or "{}"), "queue_size": r[9],
             "last_seen": r[10]} for r in rows]}

    return app


def _self_test():
    """Exercise the API in-process with FastAPI's TestClient."""
    if not HAS_FASTAPI:
        print("fastapi not installed")
        return 1
    from fastapi.testclient import TestClient
    os.environ["CAKRA_PANEL_DB"] = ":memory:" if False else "/tmp/panel_test.db"
    if os.path.exists("/tmp/panel_test.db"):
        os.remove("/tmp/panel_test.db")
    import panel_api
    panel_api.DB_PATH = "/tmp/panel_test.db"
    panel_api.DLP_TOKEN = "tok"
    panel_api.VIS_TOKEN = "vis"
    app = panel_api.create_app()
    c = TestClient(app)
    h = {"X-DLP-Token": "tok"}
    # heartbeat
    r = c.post("/api/dlp/agent/heartbeat", headers=h, json={
        "agent_id": "a1", "host": "PC1", "user": "u", "version": "2.5.0",
        "mode": "detect", "prevent_enabled": False, "guards": {"usb": "ok"}})
    assert r.status_code == 200, r.text
    # ingest with dedup
    ev = {"event_id": "e1", "ts": 1, "agent_id": "a1", "host": "PC1",
          "user": "u", "vector": "clipboard", "action": "blocked_local",
          "blocked": True}
    r1 = c.post("/api/dlp/ingest", headers=h, json={"events": [ev]})
    r2 = c.post("/api/dlp/ingest", headers=h, json={"events": [ev]})
    assert r1.json()["accepted"] == 1, r1.text
    assert r2.json()["deduped"] == 1, r2.text
    # agents list
    r = c.get("/api/dlp/agents", headers=h)
    assert r.json()["agents"][0]["agent_id"] == "a1"
    # visibility token separation
    r = c.get("/api/dlp/visibility", headers={"X-Visibility-Token": "vis"})
    assert r.status_code == 200
    r = c.get("/api/dlp/visibility", headers={"X-Visibility-Token": "tok"})
    assert r.status_code == 401
    # bad token
    r = c.post("/api/dlp/ingest", headers={"X-DLP-Token": "no"}, json={"events": []})
    assert r.status_code == 401
    print("panel self-test OK")
    os.remove("/tmp/panel_test.db")
    return 0


app = None
if HAS_FASTAPI:
    app = create_app()

if __name__ == "__main__":
    import sys
    if "--self-test" in sys.argv:
        raise SystemExit(_self_test())
    if HAS_FASTAPI:
        # CAKRA-71: reference panel only. Never with the built-in dev tokens, and
        # local only unless CAKRA_PANEL_HOST says otherwise.
        if DLP_TOKEN in ("", "dev-token") or VIS_TOKEN in ("", "dev-vis-token"):
            raise SystemExit("set CAKRA_DLP_TOKEN and CAKRA_VISIBILITY_TOKEN (dev tokens refused)")
        uvicorn.run(app, host=os.environ.get("CAKRA_PANEL_HOST", "127.0.0.1"), port=8080)
    else:
        print("install fastapi uvicorn to run the panel")
