from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

from . import edr, events

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_MAX_BODY = 8 * 1024 * 1024


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS vuln_db(
              cve TEXT, package TEXT, affected_json TEXT, fixed TEXT,
              severity TEXT, title TEXT, source TEXT, updated REAL,
              PRIMARY KEY(cve, package));
            CREATE TABLE IF NOT EXISTS vuln_sync(
              name TEXT PRIMARY KEY, ts REAL, count INTEGER, detail TEXT);
            """
        )
        cols = {r["name"] for r in c.execute("PRAGMA table_info(vuln_db)").fetchall()}
        if "epss" not in cols:
            c.execute("ALTER TABLE vuln_db ADD COLUMN epss REAL DEFAULT 0")
        if "priority" not in cols:
            c.execute("ALTER TABLE vuln_db ADD COLUMN priority REAL DEFAULT 0")
    seed()


def _record(cve: str, package: str, affected: list, fixed: str, severity: str,
            title: str, source: str, c=None) -> None:
    """Upsert satu entri vuln_db. `c` = koneksi yang sudah dibuka pemanggil
    (di dalam `with events.db()`); jangan buka db() lagi di dalamnya (L24)."""
    if c is None:
        with events.db() as conn:
            _record(cve, package, affected, fixed, severity, title, source, conn)
        return
    c.execute(
        "INSERT INTO vuln_db(cve,package,affected_json,fixed,severity,title,source,updated) "
        "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(cve,package) DO UPDATE SET "
        "affected_json=excluded.affected_json, fixed=excluded.fixed, "
        "severity=excluded.severity, title=excluded.title, updated=excluded.updated",
        (str(cve)[:32], str(package)[:120], json.dumps(affected or []),
         str(fixed or "")[:64], str(severity or "medium").lower(),
         str(title or "")[:300], str(source)[:40], time.time()))


def seed() -> int:
    count = 0
    for entry in edr._vulndb():
        cve = str(entry.get("cve") or "")
        pkg = str(entry.get("package") or "")
        if not cve or not pkg:
            continue
        _record(cve, pkg, entry.get("affected") or [], entry.get("fixed") or "",
                entry.get("severity") or "medium", entry.get("title") or "", "seed")
        count += 1
    _sync_note("seed", count, "baseline lokal")
    return count


def _sync_note(name: str, count: int, detail: str) -> None:
    with events.db() as c:
        c.execute("INSERT INTO vuln_sync(name,ts,count,detail) VALUES(?,?,?,?) "
                  "ON CONFLICT(name) DO UPDATE SET ts=excluded.ts, count=excluded.count, "
                  "detail=excluded.detail", (name, time.time(), int(count), str(detail)[:400]))


def entries() -> list[dict]:
    with events.db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM vuln_db ORDER BY cve").fetchall()]
    for row in rows:
        try:
            row["affected"] = json.loads(row.get("affected_json") or "[]")
        except json.JSONDecodeError:
            row["affected"] = []
    return rows


_SEV_WEIGHT = {"critical": 10.0, "high": 7.0, "medium": 4.0, "low": 1.0}


def priority(severity: str, epss: float = 0.0, source: str = "") -> float:
    """Prioritas = bobot severity x (0.4 + EPSS) + bonus KEV."""
    base = _SEV_WEIGHT.get(str(severity or "medium").lower(), 4.0)
    try:
        e = max(0.0, min(1.0, float(epss or 0)))
    except (TypeError, ValueError):
        e = 0.0
    bonus = 3.0 if str(source or "").lower() == "kev" else 0.0
    return round(base * (0.4 + e) + bonus, 2)


def top_priorities(limit: int = 10) -> list[dict]:
    rows = entries()
    for row in rows:
        row["priority"] = priority(row.get("severity"), row.get("epss"), row.get("source"))
    rows.sort(key=lambda r: r["priority"], reverse=True)
    return rows[:int(limit)]


def lookup(cve: str) -> list[dict]:
    cve = str(cve or "").strip().upper()
    return [r for r in entries() if str(r["cve"]).upper() == cve]


def sync_kev(actor: str = "operator") -> dict:
    req = urllib.request.Request(KEV_URL, headers={"User-Agent": "cakra-siaga/1.0",
                                                   "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read(_MAX_BODY).decode("utf-8", "replace"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        _sync_note("kev", 0, "gagal: %s" % exc)
        return {"ok": False, "error": str(exc)[:300]}

    vulns = data.get("vulnerabilities") or []
    kev_cves = {str(v.get("cveID") or "").upper() for v in vulns if v.get("cveID")}
    with events.db(write=True) as c:
        known = {str(r["cve"]).upper() for r in c.execute("SELECT cve FROM vuln_db").fetchall()}
        for vuln in vulns:
            cve = str(vuln.get("cveID") or "").upper()
            if not cve:
                continue
            product = str(vuln.get("product") or "").lower().strip()
            pkg = edr._pkg_name(product.split(" ")[0]) if product else ""
            if cve in known and not pkg:
                continue
            _record(cve, pkg or "unknown", [], "", "critical",
                    str(vuln.get("vulnerabilityName") or "Known Exploited Vulnerability"),
                    "kev", c=c)
        c.execute("UPDATE vuln_db SET severity='critical', source='kev' "
                  "WHERE UPPER(cve) IN (%s)" % ",".join("?" for _ in kev_cves),
                  tuple(kev_cves)) if kev_cves else None
    _sync_note("kev", len(kev_cves), "%s dirilis %s" % (data.get("catalogVersion", "?"),
                                                        data.get("dateReleased", "?")))
    events.audit(actor, "VULN_SYNC_KEV", "%d cve" % len(kev_cves))
    return {"ok": True, "kev": len(kev_cves), "catalog": data.get("catalogVersion"),
            "released": data.get("dateReleased")}


def sync_epss(actor: str = "operator") -> dict:
    cves = sorted({str(r["cve"]).upper() for r in entries() if r.get("cve")})
    if not cves:
        return {"ok": False, "error": "vuln_db kosong"}
    updated = 0
    errors = []
    for i in range(0, len(cves), 80):
        chunk = cves[i:i + 80]
        url = EPSS_URL + "?cve=" + ",".join(chunk)
        req = urllib.request.Request(url, headers={"User-Agent": "cakra-siaga/1.0",
                                                   "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read(_MAX_BODY).decode("utf-8", "replace"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            errors.append(str(exc)[:120])
            continue
        with events.db() as c:
            for item in data.get("data") or []:
                cve = str(item.get("cve") or "").upper()
                try:
                    score = float(item.get("epss") or 0)
                except (TypeError, ValueError):
                    continue
                if not cve:
                    continue
                c.execute("UPDATE vuln_db SET epss=? WHERE UPPER(cve)=?", (score, cve))
                updated += 1
    _sync_note("epss", updated, "; ".join(errors)[:300] or "ok")
    events.audit(actor, "VULN_SYNC_EPSS", "%d cve" % updated)
    return {"ok": not errors, "updated": updated, "errors": errors[:3]}


def sync_nvd(actor: str = "operator", days: int = 7) -> dict:
    """Tarik CVE yang berubah dalam N hari; CPE product dipetakan ke nama paket."""
    end = time.time()
    start = end - max(1, int(days)) * 86400
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    url = (NVD_URL + "?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=200"
           % (time.strftime(fmt, time.gmtime(start)), time.strftime(fmt, time.gmtime(end))))
    headers = {"User-Agent": "cakra-siaga/1.0", "Accept": "application/json"}
    key = os.environ.get("GARUDA_NVD_KEY")
    if key:
        headers["apiKey"] = key
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read(_MAX_BODY).decode("utf-8", "replace"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        _sync_note("nvd", 0, "gagal: %s" % exc)
        return {"ok": False, "error": str(exc)[:300]}
    count = 0
    for item in data.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        cid = str(cve.get("id") or "").upper()
        if not cid:
            continue
        desc = ""
        for d in cve.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = str(d.get("value") or "")
                break
        severity = "medium"
        metrics = cve.get("metrics") or {}
        for key_name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for m in metrics.get(key_name) or []:
                sev = str(((m.get("cvssData") or {}).get("baseSeverity")) or "").lower()
                if sev in _SEV_WEIGHT:
                    severity = sev
                    break
            if severity != "medium":
                break
        products = set()
        for conf in cve.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    parts = str(match.get("criteria") or "").split(":")
                    if len(parts) > 4 and parts[4]:
                        products.add(edr._pkg_name(parts[4]))
        for pkg in products or {"unknown"}:
            _record(cid, pkg, [], "", severity, desc or cid, "nvd")
            count += 1
    _sync_note("nvd", count, "%d CVE" % len(data.get("vulnerabilities") or []))
    events.audit(actor, "VULN_SYNC_NVD", "%d entri" % count)
    return {"ok": True, "entries": count,
            "cves": len(data.get("vulnerabilities") or [])}


def match_packages(packages: list) -> list[dict]:
    installed: dict[str, str] = {}
    for pkg in packages or []:
        if isinstance(pkg, dict):
            name, ver = pkg.get("name"), pkg.get("version")
        elif isinstance(pkg, str):
            parts = pkg.split()
            name, ver = (parts[0], parts[1]) if len(parts) > 1 else (parts[0], "")
        else:
            continue
        name = edr._pkg_name(name)
        if name and ver and name not in installed:
            installed[name] = str(ver)

    out, seen = [], set()
    for entry in entries():
        pkg = edr._pkg_name(entry.get("package", ""))
        if not pkg or pkg not in installed:
            continue
        ver = installed[pkg]
        if not any(edr._range_match(ver, rng) for rng in entry.get("affected") or []):
            continue
        key = (entry["cve"], pkg)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "cve": entry["cve"], "package": pkg, "installed": ver,
            "fixed": entry.get("fixed") or "", "severity": entry.get("severity") or "medium",
            "title": entry.get("title") or "", "source": entry.get("source") or "db",
            "epss": entry.get("epss") or 0,
            "priority": priority(entry.get("severity"), entry.get("epss"), entry.get("source")),
        })
    return out


def scan(actor: str = "operator") -> dict:
    total, hosts = 0, 0
    with events.db() as c:
        rows = c.execute("SELECT endpoint_id, packages_json FROM edr_inventory").fetchall()
    for row in rows:
        try:
            packages = json.loads(row["packages_json"] or "[]")
        except json.JSONDecodeError:
            continue
        findings = match_packages(packages)
        edr._store_vulns(int(row["endpoint_id"]), findings)
        total += len(findings)
        hosts += 1 if findings else 0
    _sync_note("scan", total, "%d host, %d temuan" % (hosts, total))
    events.audit(actor, "VULN_SCAN", "%d temuan / %d host" % (total, hosts))
    return {"ok": True, "hosts": hosts, "findings": total}


def state() -> dict:
    with events.db() as c:
        total = c.execute("SELECT COUNT(*) n FROM vuln_db").fetchone()["n"]
        by_sev = {r["severity"]: r["n"] for r in c.execute(
            "SELECT severity, COUNT(*) n FROM vuln_db GROUP BY severity").fetchall()}
        by_src = {r["source"]: r["n"] for r in c.execute(
            "SELECT source, COUNT(*) n FROM vuln_db GROUP BY source").fetchall()}
        syncs = [dict(r) for r in c.execute(
            "SELECT * FROM vuln_sync ORDER BY ts DESC LIMIT 10").fetchall()]
        open_findings = c.execute(
            "SELECT COUNT(*) n FROM edr_vulns WHERE status='open'").fetchone()["n"]
    with events.db() as c:
        epss_cov = c.execute("SELECT COUNT(*) n FROM vuln_db WHERE epss>0").fetchone()["n"]
    return {"entries": total, "by_severity": by_sev, "by_source": by_src,
            "open_findings": open_findings, "syncs": syncs,
            "epss_covered": epss_cov, "top": top_priorities(10),
            "kev_url": KEV_URL, "nvd": bool(os.environ.get("GARUDA_NVD_KEY"))}
