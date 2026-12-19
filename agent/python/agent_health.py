#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 EVENT KESEHATAN AGENT (CAKRA-85)
==============================================================================

Hal yang dulu hanya masuk log lokal dan tidak pernah terlihat di panel:

  malware_scan_partial   pemindaian USB berhenti di batas (jumlah file, kedalaman
                         folder, waktu) atau melewati file yang terlalu besar /
                         arsip yang terlalu besar untuk diperiksa (CAKRA-82 N11)
  malware_worker_stuck   pemindai malware tidak selesai satu pekerjaan dalam
                         waktu wajar; agent memulai pemindai baru (N10)
  watermark_missing      kebijakan meminta watermark layar tetapi proses overlay
                         di sesi pengguna tidak berjalan (N25)

Bentuknya event endpoint biasa (action report, severity low/medium,
kind "agent_health") sehingga muncul di DLP Events. Server menyimpannya tanpa
syarat validators (server/core/dlp.py, kind agent_health).
==============================================================================
"""

import hashlib
import os
import time

CHECKS = ("malware_scan_partial", "malware_worker_stuck", "watermark_missing")


def health_event(shipper, check, policy, detail="", severity="low", destination="",
                 dest_type="local", path="", user="", extra=None, now=None):
    """Event dict untuk CakraShipper.enqueue. `extra` masuk ke ev["health"]."""
    now = int(time.time() if now is None else now)
    host = getattr(shipper, "host", "") or os.environ.get("COMPUTERNAME", "") or \
        os.environ.get("HOSTNAME", "")
    health = {"check": check, "detail": str(detail or "")[:300]}
    health.update(dict(extra or {}))
    eid = hashlib.sha256(("health|%s|%s|%s|%s|%d" % (
        host, check, destination, path, now // 3600)).encode("utf-8")).hexdigest()
    return {
        "ts": now, "channel": "endpoint", "host": host,
        "user": str(user or getattr(shipper, "user", "") or ""),
        "policy": str(policy)[:120], "action": "report",
        "severity": severity if severity in ("low", "medium", "high") else "low",
        "data_class": "AGENT_HEALTH",
        "destination": str(destination or "")[:256], "destination_type": dest_type,
        "path": str(path or "")[:1024], "bytes": 0, "confidence": 0.0,
        "validators": [], "match_count": 0, "evidence": "",
        "agent": "%s/%s" % (getattr(shipper, "agent_tag", "ref-py"),
                            getattr(shipper, "agent_version", "")),
        "event_id": eid, "audit": False, "kind": "agent_health", "health": health,
    }


def send(shipper, ev, log_fn=print):
    """Masukkan ke antrean shipper; tanpa panel hanya dicatat. Tidak pernah raise."""
    if shipper is None:
        log_fn("[health] %s (tanpa panel)" % ev.get("policy"))
        return False
    try:
        shipper.enqueue(ev)
        return True
    except Exception as e:  # noqa: BLE001
        log_fn("[health] event tidak masuk antrean: %s" % e)
        return False
