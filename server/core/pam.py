"""PAM/IAM adapters and dashboard aggregation for Cakra Siaga.

Identity storage and JWT issuance stay in auth.py.  This module owns the
privileged-access policy surface: break-glass IP policy, audit queries, and the
read models consumed by the admin/user dashboards.
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
from typing import Protocol

from . import auth, dlp, dlp_playbooks, edr, events, remote_assist, siem

PAM_IP_ALLOWLIST = [
    item.strip() for item in os.environ.get("PAM_IP_ALLOWLIST", "").split(",")
    if item.strip()
]


class IdentityProvider(Protocol):
    name: str

    def authenticate(self, username: str, password: str,
                     mfa_code: str = "", client: str = "") -> dict: ...

    def get_user(self, username: str) -> dict | None: ...


class LocalIdentityProvider:
    name = "local"

    def authenticate(self, username: str, password: str,
                     mfa_code: str = "", client: str = "") -> dict:
        return auth.login(username, password, client=client, mfa_code=mfa_code)

    def get_user(self, username: str) -> dict | None:
        return auth.get_user_by_username(username)


LOCAL_IDENTITY_PROVIDER = LocalIdentityProvider()


def ip_allowed(ip: str) -> bool:
    if not PAM_IP_ALLOWLIST:
        return True
    try:
        addr = ipaddress.ip_address(str(ip or "").split(",")[0].strip())
    except ValueError:
        return False
    for item in PAM_IP_ALLOWLIST:
        try:
            if "/" in item:
                if addr in ipaddress.ip_network(item, strict=False):
                    return True
            elif addr == ipaddress.ip_address(item):
                return True
        except ValueError:
            continue
    return False


def _loads(raw: str, default):
    try:
        return json.loads(raw) if raw else default
    except (TypeError, ValueError):
        return default


def _alert_view(det: dict) -> dict:
    ev = det.get("evidence") or {}
    status_map = {
        "open": "baru",
        "ack": "dibaca",
        "closed": "ditindaklanjuti",
        "false_positive": "false_positive",
    }
    return {
        "id": det.get("id"),
        "ts": det.get("ts"),
        "rule_id": det.get("rule_id") or "",
        "title": det.get("title") or "",
        "description": det.get("description") or "",
        "severity": det.get("severity") or "",
        "category": det.get("category") or "",
        "entity": det.get("entity") or "",
        "source": det.get("source") or "",
        "channel": ev.get("channel") or ev.get("policy") or det.get("source") or "",
        "status": det.get("status") or "open",
        "status_label": status_map.get(det.get("status") or "open", "baru"),
        "incident_id": det.get("incident_id"),
        "evidence": ev,
    }


def overview(tenant: str | None = None) -> dict:
    users = auth.list_users()
    role_counts: dict[str, int] = {}
    for user in users:
        role = str(user.get("role") or "user")
        role_counts[role] = role_counts.get(role, 0) + 1
    now = time.time()
    with events.db() as c:
        quarantine = 0
        try:
            quarantine = int(c.execute(
                "SELECT COUNT(*) FROM dlp_actions WHERE status='ok' AND "
                "(LOWER(kind) LIKE '%quarantine%' OR LOWER(kind) LIKE '%block%')"
            ).fetchone()[0])
        except Exception:
            pass
        active_sessions = int(c.execute(
            "SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL AND expires_at>?",
            (now,)).fetchone()[0])
    # CAKRA-41 (U2): alert and PC numbers come from the shared summary, the same
    # source as the Dashboard, DLP and Remote pages.
    from . import summary
    sm = summary.counts(tenant)
    try:
        playbooks = dlp_playbooks.active_playbooks(tenant or "default")
    except Exception:
        playbooks = []
    return {
        "ok": True,
        "users_total": len(users),
        "users_active": sum(1 for user in users if user.get("is_active")),
        "roles": role_counts,
        "alerts_24h": sm["alerts_24h"],
        "alerts_open": sm["alerts_open"],
        "quarantined": quarantine,
        "pcs_online": sm["pcs_online"],
        "pcs_total": sm["pcs_total"],
        "summary": sm,
        "active_sessions": active_sessions,
        "policy_mode": dlp.mode(),
        "playbooks_active": len(playbooks),
        "playbook_versions": [
            {"id": pb.get("id"), "name": pb.get("name"), "version": pb.get("version"),
             "mode": pb.get("mode"), "rules": pb.get("rule_count", 0)}
            for pb in playbooks
        ],
        "ts": now,
    }


def alerts(limit: int = 200, severity: str = "", rule: str = "", channel: str = "",
           status: str = "", since: float = 0, q: str = "",
           tenant: str | None = None) -> list[dict]:
    return [_alert_view(d) for d in siem.list_detections(
        siem.clamp_limit(limit or 200, 200, 1000), status, tenant, severity=severity, rule=rule,
        channel=channel, since=float(since or 0), q=q)]


def alert_detail(det_id: int) -> dict | None:
    with events.db() as c:
        row = c.execute("SELECT * FROM siem_detections WHERE id=?", (int(det_id),)).fetchone()
    if not row:
        return None
    det = dict(row)
    det["evidence"] = _loads(det.get("evidence_json"), {})
    det["mitre"] = _loads(det.get("mitre_json"), [])
    return _alert_view(det) | {"evidence": det["evidence"], "mitre": det["mitre"]}


def set_alert_status(det_id: int, status: str, actor: str) -> dict:
    try:
        siem.set_detection_status(int(det_id), status, actor=actor)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    auth.audit_event(actor, "alert_" + str(status).lower(), target="#%s" % det_id,
                     detail={"detection_id": int(det_id), "status": status})
    return {"ok": True, "id": int(det_id), "status": status}


def escalate_alert(det_id: int, actor: str) -> dict:
    det = alert_detail(int(det_id))
    if not det:
        raise ValueError("deteksi tidak ditemukan")
    incident = siem.create_incident(
        title="[DASHBOARD] %s" % (det.get("title") or det.get("rule_id") or "alert"),
        severity=det.get("severity") or "medium",
        detection_ids=[int(det_id)],
        summary="Escalated from admin dashboard by %s. Entity=%s Rule=%s" %
                (actor, det.get("entity") or "-", det.get("rule_id") or "-"),
        actor=actor,
    )
    auth.audit_event(actor, "alert_escalated", target="#%s" % det_id,
                     detail={"detection_id": int(det_id), "incident_id": incident.get("id")})
    return {"ok": True, "detection": det, "incident": incident}


def my_alerts(username: str, limit: int = 100, tenant: str | None = None) -> list[dict]:
    needle = str(username or "").strip()
    if not needle:
        return []
    return [_alert_view(d) for d in siem.list_detections(
        siem.clamp_limit(limit or 100, 100, 500), tenant=tenant, mentions=needle)]


def my_status(username: str, email: str = "") -> dict:
    needle = (username or email or "").strip().lower()
    remote = []
    endpoints = []
    try:
        remote = remote_assist.list_agents()
    except Exception:
        pass
    try:
        endpoints = edr.list_endpoints()
    except Exception:
        pass

    def match(value) -> bool:
        return bool(needle and needle in str(value or "").lower())

    for agent in remote:
        if match(agent.get("agent_id")) or match(agent.get("host")):
            return {
                "ok": True, "mock": False, "source": "remote_agent",
                "agent_online": bool(agent.get("online")),
                "agent_name": agent.get("agent_id") or agent.get("host") or "",
                "host": agent.get("host") or "", "last_seen": agent.get("last_seen"),
                "playbook_version": _active_playbook_version(),
            }
    for endpoint in endpoints:
        if match(endpoint.get("hostname")) or match(endpoint.get("host_id")):
            return {
                "ok": True, "mock": False, "source": "edr",
                "agent_online": endpoint.get("status") == "online",
                "agent_name": endpoint.get("hostname") or endpoint.get("host_id") or "",
                "host": endpoint.get("hostname") or "", "last_seen": endpoint.get("last_seen"),
                "playbook_version": _active_playbook_version(),
            }
    return {
        "ok": True, "mock": True, "source": "mock",
        "agent_online": False,
        "agent_name": username or "perangkat belum terdaftar",
        "host": "", "last_seen": None,
        "playbook_version": _active_playbook_version(),
        "note": "Belum ada heartbeat endpoint untuk user ini.",
    }


def _active_playbook_version() -> int:
    try:
        playbooks = dlp_playbooks.active_playbooks("default")
        return int(playbooks[0].get("version") or 0) if playbooks else 0
    except Exception:
        return 0


def my_notifications(username: str, limit: int = 50) -> list[dict]:
    needle = str(username or "").strip().lower()
    out = []
    with events.db() as c:
        rows = c.execute(
            "SELECT * FROM remote_sessions ORDER BY ts DESC LIMIT 200").fetchall()
    for row in rows:
        session = dict(row)
        blob = " ".join(str(session.get(k) or "") for k in
                        ("actor", "host", "agent_id", "consent_by")).lower()
        if needle and needle not in blob:
            continue
        status = str(session.get("status") or "")
        message = {
            "pending_consent": "Permintaan sesi remote assist menunggu persetujuan Anda.",
            "active": "Sesi remote assist sedang berjalan.",
            "denied": "Permintaan remote assist ditolak.",
            "ended": "Sesi remote assist selesai.",
            "expired": "Sesi remote assist kedaluwarsa.",
        }.get(status, "Notifikasi remote assist: %s" % status)
        out.append({
            "id": session.get("id"),
            "ts": session.get("ts"),
            "kind": "remote_assist",
            "status": status,
            "message": message,
            "purpose": session.get("purpose") or "",
            "host": session.get("host") or "",
        })
        if len(out) >= max(1, min(int(limit or 50), 200)):
            break
    return out


def privacy_ack(username: str, ip: str = "", user_agent: str = "") -> dict:
    auth.audit_event(username, "privacy_ack", target=username,
                     detail={"policy": "privacy_consent", "version": "1"},
                     ip=ip, user_agent=user_agent)
    last = auth.list_audit(limit=1, actor=username, action="privacy_ack")
    ts = float(last[0]["ts"]) if last and last[0].get("ts") else time.time()
    return {"ok": True, "acknowledged": True, "ts": ts}


def privacy_state(username: str, tenant: str, control_roles: tuple) -> dict:
    """CAKRA-41 (U18): what the privacy text on Portal Saya must say.

    acked_at: when this user last pressed "Saya mengerti" (audit log), or None.
    direct_roles: operator roles of the user's tenant that open remote sessions
    without asking ("Langsung", a red bar shows on the PC); the other control
    roles ask first."""
    last = auth.list_audit(limit=1, actor=username, action="privacy_ack")
    acked = float(last[0]["ts"]) if last and last[0].get("ts") else None
    enabled = remote_assist.enabled()
    modes = remote_assist.consent_modes(tenant or "default")["modes"] if enabled else {}
    direct = [r for r in control_roles if modes.get(r) == "direct"]
    return {"ok": True, "acknowledged": acked is not None, "acked_at": acked,
            "remote_enabled": enabled, "direct_roles": direct,
            "ask_roles": [r for r in control_roles if r not in direct]}
