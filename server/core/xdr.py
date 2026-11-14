"""XDR correlation graph — node/edge relationship antar entitas keamanan.

Node : ip, host, user, detection, incident, action (SOAR), finding, ioc.
Edge : triggers (ip→det), belongs (det→incident), responds (incident→action),
       touches (det→host/user), mentions (finding→vuln/ioc), maps (ioc→ip/domain).

Semua query tenant-scoped lewat tenancy helper; node unik per (type, id).
"""
from __future__ import annotations

import time

from . import events, tenancy

_LIMIT_DET = 200
_LIMIT_EV = 400


def _rows(sql: str, args: list | tuple = ()) -> list[dict]:
    with events.db() as c:
        try:
            return [dict(r) for r in c.execute(sql, args).fetchall()]
        except Exception:
            return []


class _Graph:
    def __init__(self):
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []
        self._edge_keys: set[tuple] = set()

    def node(self, nid: str, ntype: str, label: str, **extra) -> str:
        if nid not in self.nodes:
            self.nodes[nid] = {"id": nid, "type": ntype, "label": label[:90], **extra}
        return nid

    def edge(self, src: str, dst: str, rel: str, weight: float = 1.0) -> None:
        key = (src, dst, rel)
        if key in self._edge_keys or src not in self.nodes or dst not in self.nodes:
            return
        self._edge_keys.add(key)
        self.edges.append({"source": src, "target": dst, "rel": rel,
                           "weight": round(weight, 2)})


def graph(tenant: str | None = None, hours: float = 24,
          detection_id: int = 0) -> dict:
    tenant = tenancy.normalize(tenant) if tenant else None
    cutoff = time.time() - max(0.25, min(hours, 24 * 14)) * 3600
    g = _Graph()

    dargs: list = [cutoff]
    dw = _w("tenant_id", tenant, dargs)
    dsql = ("SELECT * FROM siem_detections WHERE ts>=?%s" % dw)
    if detection_id:
        dsql += " AND id=?"
        dargs.append(int(detection_id))
    dsql += " ORDER BY id DESC LIMIT ?"
    dargs.append(_LIMIT_DET)
    dets = _rows(dsql, dargs)

    inc_ids: set[int] = set()
    for d in dets:
        dn = g.node("det:%d" % d["id"], "detection", d.get("title") or d["rule_id"],
                    severity=d.get("severity"), rule_id=d.get("rule_id"),
                    status=d.get("status"), ts=d.get("ts"))
        ent = str(d.get("entity") or "")
        if ent:
            etype = "ip" if _looks_ip(ent) else "entity"
            en = g.node("ent:%s" % ent, etype, ent)
            g.edge(en, dn, "triggers", weight=_sev_w(d.get("severity")))
        if d.get("incident_id"):
            inc_ids.add(int(d["incident_id"]))
        ev = {}
        try:
            import json
            ev = json.loads(d.get("evidence_json") or "{}")
        except Exception:
            pass
        for key, ntype in (("host", "host"), ("user", "user"), ("process", "process")):
            val = str(ev.get(key) or "")
            if val:
                n = g.node("%s:%s" % (ntype, val), ntype, val)
                g.edge(dn, n, "touches")

    if inc_ids:
        qmarks = ",".join("?" for _ in inc_ids)
        iargs: list = list(inc_ids)
        iw = _w("tenant_id", tenant, iargs)
        incs = _rows("SELECT * FROM siem_incidents WHERE id IN (%s)%s" % (qmarks, iw),
                     iargs)
        for inc in incs:
            inode = g.node("inc:%d" % inc["id"], "incident",
                           inc.get("title") or "incident #%d" % inc["id"],
                           severity=inc.get("severity"), status=inc.get("status"))
            import json
            for did in _safe_ids(inc.get("detection_ids")):
                if "det:%d" % did in g.nodes:
                    g.edge("det:%d" % did, inode, "belongs")
            runs = _rows(
                "SELECT id, status, playbook_id, ts FROM soar_runs "
                "WHERE detection_id IN (%s) ORDER BY id DESC LIMIT 20" % qmarks,
                list(inc_ids))
            for r in runs:
                rn = g.node("run:%d" % r["id"], "action", "SOAR run #%d" % r["id"],
                            status=r.get("status"))
                g.edge(inode, rn, "responds")

    # IoC dari event jaringan yang cocok deteksi (IOC-MATCH-001)
    iargs2: list = [cutoff]
    iw2 = _w("tenant_id", tenant, iargs2)
    iocs = _rows(
        "SELECT entity, evidence_json FROM siem_detections "
        "WHERE rule_id='IOC-MATCH-001' AND ts>=?%s ORDER BY id DESC LIMIT 50" % iw2,
        iargs2)
    for d in iocs:
        import json
        try:
            ev = json.loads(d.get("evidence_json") or "{}")
        except Exception:
            ev = {}
        ioc_val = str(ev.get("ioc") or ev.get("value") or d.get("entity") or "")
        if not ioc_val:
            continue
        inode = g.node("ioc:%s" % ioc_val, "ioc", ioc_val)
        ent = str(d.get("entity") or "")
        if ent and ("ent:%s" % ent) in g.nodes:
            g.edge(inode, "ent:%s" % ent, "maps", weight=1.5)

    return {"tenant": tenant or "all", "hours": hours,
            "nodes": list(g.nodes.values()), "edges": g.edges,
            "counts": {"detections": len(dets), "incidents": len(inc_ids),
                       "nodes": len(g.nodes), "edges": len(g.edges)}}


def _w(col: str, tenant: str | None, args: list) -> str:
    w, wargs = tenancy.tenant_where(col, tenant)
    args.extend(wargs)
    return w


def _looks_ip(v: str) -> bool:
    parts = v.split(".")
    if len(parts) != 4:
        return ":" in v
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _sev_w(sev: str | None) -> float:
    return {"critical": 3.0, "high": 2.0, "medium": 1.2, "low": 0.6}.get(
        str(sev or "").lower(), 1.0)


def _safe_ids(raw) -> list[int]:
    import json
    try:
        return [int(x) for x in (json.loads(raw or "[]") if isinstance(raw, str) else raw or [])]
    except Exception:
        return []
