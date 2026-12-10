"""EDR core: agent build, endpoint registry, inventory, FIM, vulnerability
matching, rootkit/malware telemetry, active response (HITL), allowlist bridge.

Agent ingress diautentikasi X-Agent-Key (per-build). Semua event EDR
dinormalisasi lalu dikirim ke siem.ingest() supaya rule engine + SOAR jalan.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import threading
import time

from . import events, siem

OS_ARCH = {"linux": ("amd64", "arm64", "386"), "darwin": ("amd64", "arm64"),
           "windows": ("amd64", "arm64", "386")}
ENDPOINT_STALE = 300.0
TPL_PATH = os.path.join(os.path.dirname(__file__), "edr_agent.tpl")
VULNDB_PATH = os.path.join(os.path.dirname(__file__), "edr_vulndb.json")

_vulndb_cache: list | None = None


def init_db() -> None:
    if os.environ.get("DATA_DIR"):
        os.makedirs(os.environ["DATA_DIR"], exist_ok=True)
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS edr_builds(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, name TEXT, os TEXT, arch TEXT, file TEXT, size INTEGER,
              agent_key TEXT UNIQUE, note TEXT);
            CREATE TABLE IF NOT EXISTS edr_endpoints(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, build_id INTEGER, host_id TEXT, hostname TEXT, os TEXT,
              kernel TEXT, arch TEXT, ip TEXT, cpu INTEGER, mem_mb INTEGER,
              disks_json TEXT, agent_version TEXT, last_seen REAL,
              status TEXT DEFAULT 'online', packages_json TEXT,
              UNIQUE(build_id, host_id));
            CREATE TABLE IF NOT EXISTS edr_inventory(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, endpoint_id INTEGER UNIQUE, packages_json TEXT, updated REAL);
            CREATE TABLE IF NOT EXISTS edr_fim(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, endpoint_id INTEGER, path TEXT, change TEXT,
              old_sha256 TEXT, new_sha256 TEXT, size INTEGER, user TEXT, process TEXT);
            CREATE INDEX IF NOT EXISTS idx_edr_fim_ts ON edr_fim(ts);
            CREATE TABLE IF NOT EXISTS edr_vulns(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, endpoint_id INTEGER, cve TEXT, package TEXT, installed TEXT,
              fixed TEXT, severity TEXT, title TEXT, status TEXT DEFAULT 'open',
              UNIQUE(endpoint_id, cve, package));
            CREATE TABLE IF NOT EXISTS edr_actions(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL, endpoint_id INTEGER, kind TEXT, target TEXT,
              status TEXT DEFAULT 'pending', requested_by TEXT, approved_by TEXT,
              result TEXT, done_ts REAL);
            CREATE TABLE IF NOT EXISTS edr_artifacts(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, endpoint_id INTEGER,
              name TEXT, sha256 TEXT, size INTEGER, content TEXT, custody TEXT);
            """
        )
        cols = {r["name"] for r in c.execute("PRAGMA table_info(edr_actions)").fetchall()}
        if "domain_result" not in cols:
            c.execute("ALTER TABLE edr_actions ADD COLUMN domain_result TEXT")
        _migrate_build_keys(c)
        if "last_batch" not in {r["name"] for r in c.execute("PRAGMA table_info(edr_endpoints)")}:
            c.execute("ALTER TABLE edr_endpoints ADD COLUMN last_batch TEXT")
        acols = {r["name"] for r in c.execute("PRAGMA table_info(edr_artifacts)").fetchall()}
        icols = {r["name"] for r in c.execute("PRAGMA table_info(edr_inventory)").fetchall()}
        for col in ("hash", "agent_hash"):
            if col not in icols:
                c.execute("ALTER TABLE edr_inventory ADD COLUMN %s TEXT" % col)
        if "encoding" not in acols:
            c.execute("ALTER TABLE edr_artifacts ADD COLUMN encoding TEXT DEFAULT 'utf8'")


# ── agent build ────────────────────────────────────────────────────────────
ROTATE_GRACE_HOURS = 24  # the old key keeps working this long after a rotation
ROTATE_GRACE_MAX = 24 * 30


def _key_hash(key: str) -> str:
    return "sha256:" + hashlib.sha256(str(key).encode()).hexdigest()


def _migrate_build_keys(c) -> None:
    """T13: the database keeps hashes only. Installed agents still send the same
    key, so they keep working."""
    cols = {r["name"] for r in c.execute("PRAGMA table_info(edr_builds)").fetchall()}
    for name, kind in (("revoked_at", "REAL"), ("prev_key", "TEXT"), ("prev_key_until", "REAL")):
        if name not in cols:
            c.execute("ALTER TABLE edr_builds ADD COLUMN %s %s" % (name, kind))
    for r in c.execute("SELECT id, agent_key FROM edr_builds WHERE agent_key IS NOT NULL "
                       "AND agent_key NOT LIKE 'sha256:%'").fetchall():
        c.execute("UPDATE edr_builds SET agent_key=? WHERE id=?",
                  (_key_hash(r["agent_key"]), r["id"]))


def _agent_dir() -> str:
    """The generated agents contain their key: only for the server's own user."""
    base = os.environ.get("DATA_DIR", ".")
    path = os.path.join(base, "edr_agents")
    os.makedirs(path, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _render_agent(server_url: str, agent_key: str, name: str, interval: int,
                  watch_paths: list[str], log_paths: list[str], enable_response: bool) -> str:
    with open(TPL_PATH, "r", encoding="utf-8") as f:
        src = f.read()
    repl = {
        "{{SERVER_URL}}": server_url,
        "{{AGENT_KEY}}": agent_key,
        "{{AGENT_NAME}}": name,
        "{{INTERVAL}}": str(int(interval)),
        "{{WATCH_PATHS}}": json.dumps(watch_paths),
        "{{LOG_PATHS}}": json.dumps(log_paths),
        "{{ENABLE_RESPONSE}}": "True" if enable_response else "False",
    }
    for k, v in repl.items():
        src = src.replace(k, v)
    return src


def create_build(name: str = "", os_name: str = "linux", arch: str = "amd64",
                 server_url: str = "", interval: int = 15,
                 watch_paths: list[str] | None = None,
                 log_paths: list[str] | None = None,
                 enable_response: bool = True, note: str = "",
                 actor: str = "operator") -> dict:
    os_name = (os_name or "linux").strip().lower()
    arch = (arch or "amd64").strip().lower()
    if os_name not in OS_ARCH:
        raise ValueError("os harus salah satu: " + ", ".join(OS_ARCH))
    if arch not in OS_ARCH[os_name]:
        raise ValueError("arch %s tidak valid untuk %s" % (arch, os_name))
    if not re.match(r"^https?://", str(server_url or "")):
        raise ValueError("server_url harus diawali http:// atau https://")
    interval = max(5, min(int(interval or 15), 3600))
    name = str(name or "edr-agent")[:64]
    watch = [str(p) for p in (watch_paths or ["/etc", "/boot", "/usr/bin", "/usr/sbin",
                                             "/root/.ssh", "/var/spool/cron"]) if str(p)]
    logs = [str(p) for p in (log_paths or ["/var/log/auth.log", "/var/log/secure"]) if str(p)]
    key = secrets.token_hex(16)

    src = _render_agent(server_url, key, name, interval, watch, logs, bool(enable_response))
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "edr-agent"
    now = time.time()
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO edr_builds(ts,name,os,arch,file,size,agent_key,note) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (now, name, os_name, arch, "", 0, _key_hash(key), str(note or "")[:256]))
        bid = int(cur.lastrowid)
    filename = "%s-%d.py" % (safe, bid)
    path = os.path.join(_agent_dir(), os.path.basename(filename))
    with open(path, "w", encoding="utf-8") as f:
        f.write(src)
    os.chmod(path, 0o700)
    with events.db() as c:
        c.execute("UPDATE edr_builds SET file=?, size=? WHERE id=?",
                  (filename, len(src.encode("utf-8")), bid))
    events.audit(actor, "EDR_AGENT_BUILD",
                 "#%d %s %s/%s" % (bid, name, os_name, arch))
    build = _build(bid)
    if not build:
        raise ValueError("gagal menyimpan build agent")
    return _public_build(build)


def _public_build(b: dict) -> dict:
    out = dict(b)
    out.pop("agent_key", None)
    out.pop("prev_key", None)
    out["revoked"] = bool(out.get("revoked_at"))
    out["download"] = "" if out["revoked"] else "/api/edr/agents/%d/download" % b["id"]
    return out


def _build(build_id: int) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM edr_builds WHERE id=?", (int(build_id),)).fetchone()
        return dict(r) if r else None


def build_by_key(key: str) -> dict | None:
    if not key:
        return None
    th = _key_hash(key)
    with events.db() as c:
        r = c.execute(
            "SELECT * FROM edr_builds WHERE revoked_at IS NULL AND (agent_key=? "
            "OR (prev_key=? AND prev_key_until>?)) LIMIT 1", (th, th, time.time())).fetchone()
        return dict(r) if r else None


def revoke_build(build_id: int, actor: str = "operator") -> dict:
    """End the key of one build at once: every agent made from it is refused."""
    with events.db() as c:
        n = c.execute("UPDATE edr_builds SET revoked_at=?, prev_key=NULL, prev_key_until=NULL "
                      "WHERE id=? AND revoked_at IS NULL", (time.time(), int(build_id))).rowcount
    b = _build(build_id)
    if not b:
        raise ValueError("agent tidak ditemukan")
    if n:
        if b.get("file"):
            try:
                os.unlink(os.path.join(_agent_dir(), os.path.basename(b["file"])))
            except FileNotFoundError:
                pass
        events.audit(actor, "EDR_AGENT_REVOKE", "#%d %s" % (b["id"], b["name"]))
    return _public_build(b)


_KEY_LINE = re.compile(r'^AGENT_KEY = "[0-9a-f]*"$', re.M)


def rotate_build(build_id: int, grace_hours: float = ROTATE_GRACE_HOURS,
                 actor: str = "operator") -> dict:
    """New key and agent file for one build. Agents in the field cannot fetch a
    key themselves, so the old one stays valid for grace_hours (0 = not at all)
    to reinstall them."""
    path = build_path(build_id)
    if not path:
        raise ValueError("agent tidak ditemukan atau sudah dicabut")
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()
    key = secrets.token_hex(16)
    src, n = _KEY_LINE.subn('AGENT_KEY = "%s"' % key, src)
    if n != 1:
        raise ValueError("file agent tidak bisa diperbarui; buat agent baru")
    hours = max(0.0, min(float(grace_hours), ROTATE_GRACE_MAX))
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(src)
    os.chmod(tmp, 0o700)
    with events.db() as c:
        c.execute("UPDATE edr_builds SET prev_key=agent_key, prev_key_until=?, agent_key=?, size=? "
                  "WHERE id=? AND revoked_at IS NULL",
                  (time.time() + hours * 3600, _key_hash(key), len(src.encode("utf-8")),
                   int(build_id)))
        os.replace(tmp, path)
    events.audit(actor, "EDR_AGENT_ROTATE", "#%d grace=%gh" % (int(build_id), hours))
    return _public_build(_build(build_id) or {})


# T13: uploads per minute. Agents report every 5 s at most; the per-build limits
# only stop a leaked key from filling the disk.
RATE_WINDOW = 60.0
TELEMETRY_PER_HOST = 60
TELEMETRY_PER_BUILD = 6000
ARTIFACTS_PER_BUILD = 120
_rate: dict[str, tuple[float, int]] = {}
_rate_lock = threading.Lock()


class RateLimited(Exception):
    pass


def _limit(name: str, limit: int) -> None:
    now = time.monotonic()
    with _rate_lock:
        if len(_rate) > 5000:
            for k in [k for k, (start, _) in _rate.items() if now - start >= RATE_WINDOW]:
                del _rate[k]
        start, n = _rate.get(name, (now, 0))
        if now - start >= RATE_WINDOW:
            start, n = now, 0
        if n >= limit:
            raise RateLimited()
        _rate[name] = (start, n + 1)


def build_path(build_id: int) -> str | None:
    b = _build(build_id)
    if not b or not b.get("file") or b.get("revoked_at"):
        return None
    path = os.path.join(_agent_dir(), os.path.basename(b["file"]))
    return path if os.path.isfile(path) else None


def list_builds() -> list[dict]:
    with events.db() as c:
        cur = c.execute("SELECT * FROM edr_builds ORDER BY id DESC LIMIT 100")
        return [_public_build(dict(r)) for r in cur.fetchall()]


# ── endpoints ──────────────────────────────────────────────────────────────
def _upsert_endpoint(build: dict, info: dict) -> int:
    now = time.time()
    host_id = str(info.get("host_id") or info.get("hostname") or "unknown")[:128]
    hostname = str(info.get("hostname") or host_id)[:128]
    os_name = str(info.get("os") or "")[:64]
    kernel = str(info.get("kernel") or "")[:128]
    arch = str(info.get("arch") or "")[:32]
    ip = str(info.get("ip") or "")[:64]
    try:
        cpu = int(info.get("cpu") or 0)
    except (TypeError, ValueError):
        cpu = 0
    try:
        mem = int(info.get("mem_mb") or 0)
    except (TypeError, ValueError):
        mem = 0
    disks = json.dumps(info.get("disks") or [])
    if len(disks) > 4096:
        disks = "[]"
    version = str(info.get("agent_version") or "1.0")[:32]
    with events.db() as c:
        c.execute(
            "INSERT INTO edr_endpoints(ts,build_id,host_id,hostname,os,kernel,arch,ip,"
            "cpu,mem_mb,disks_json,agent_version,last_seen,status) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?, 'online') "
            "ON CONFLICT(build_id,host_id) DO UPDATE SET hostname=excluded.hostname, "
            "os=excluded.os, kernel=excluded.kernel, arch=excluded.arch, ip=excluded.ip, "
            "cpu=excluded.cpu, mem_mb=excluded.mem_mb, disks_json=excluded.disks_json, "
            "agent_version=excluded.agent_version, last_seen=excluded.last_seen, "
            "status='online'",
            (now, int(build["id"]), host_id, hostname, os_name, kernel, arch, ip,
             cpu, mem, disks, version, now))
        r = c.execute("SELECT id FROM edr_endpoints WHERE build_id=? AND host_id=?",
                      (int(build["id"]), host_id)).fetchone()
    return int(r["id"])


_PACKAGES_MAX = 20000
_VULN_LOCK = threading.Lock()
# endpoint -> (inventory hash, hash claimed by the agent, findings)
_VULN_SEEN: dict[int, tuple[str, str, list[dict]]] = {}


def _clean_packages(raw) -> list[dict]:
    out = []
    for p in (raw if isinstance(raw, list) else [])[:_PACKAGES_MAX]:
        if isinstance(p, str):
            name, _, ver = p.partition(" ")
        elif isinstance(p, dict):
            name, ver = p.get("name"), p.get("version")
        else:
            continue
        if name:
            out.append({"name": str(name)[:200], "version": str(ver or "").strip()[:100]})
    return out


def _update_inventory(eid: int, info: dict) -> tuple[list[dict], bool]:
    """Store the package list only when it changed (L30). Agents before 1.1 send the
    full list every cycle; newer ones send `packages_hash` and the list on change.
    An empty list means the agent could not read it: the stored one stays.
    Returns (vulnerabilities of this endpoint, the agent must send its full list)."""
    packages = _clean_packages(info.get("packages"))
    claimed = str(info.get("packages_hash") or "")[:64]
    if not packages:
        with events.db() as c:
            r = c.execute("SELECT agent_hash FROM edr_inventory WHERE endpoint_id=?",
                          (eid,)).fetchone()
        with _VULN_LOCK:
            seen = _VULN_SEEN.get(eid)
        # no `seen`: the panel restarted, match once more against its vulndb
        return (seen[2] if seen else []), bool(claimed) and (
            not seen or not r or r["agent_hash"] != claimed)
    text = json.dumps(packages, ensure_ascii=False)
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    with _VULN_LOCK:
        seen = _VULN_SEEN.get(eid)
    if seen and seen[:2] == (digest, claimed):
        return seen[2], False
    now = time.time()
    with events.db(write=True) as c:
        r = c.execute("SELECT hash, agent_hash FROM edr_inventory WHERE endpoint_id=?",
                      (eid,)).fetchone()
        if not r or r["hash"] != digest or (claimed and r["agent_hash"] != claimed):
            c.execute(
                "INSERT INTO edr_inventory(ts,endpoint_id,packages_json,updated,hash,agent_hash) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(endpoint_id) DO UPDATE SET "
                "packages_json=excluded.packages_json, updated=excluded.updated, "
                "ts=excluded.ts, hash=excluded.hash, agent_hash=excluded.agent_hash",
                (now, eid, text, now, digest, claimed))
            # one copy is enough: older versions kept a second one here
            c.execute("UPDATE edr_endpoints SET packages_json=NULL "
                      "WHERE id=? AND packages_json IS NOT NULL", (eid,))
    # also once per endpoint after a restart: the bundled vulndb may be newer
    findings = match_vulns(packages)
    if findings:
        _store_vulns(eid, findings)
    with _VULN_LOCK:
        _VULN_SEEN[eid] = (digest, claimed, findings)
    return findings, False


def _endpoint(eid: int) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT * FROM edr_endpoints WHERE id=?", (int(eid),)).fetchone()
        return dict(r) if r else None


def list_endpoints() -> list[dict]:
    now = time.time()
    with events.db() as c:
        cur = c.execute("SELECT * FROM edr_endpoints ORDER BY last_seen DESC LIMIT 500")
        seen: set[str] = set()
        out = []
        for r in cur.fetchall():
            d = dict(r)
            ident = str(d.get("host_id") or d.get("hostname") or d.get("id"))
            if ident in seen:
                continue  # build baru dari host yang sama tidak digandakan di UI
            seen.add(ident)
            stale = now - float(d.get("last_seen") or 0) > ENDPOINT_STALE
            d["status"] = "offline" if stale else "online"
            d.pop("packages_json", None)
            out.append(d)
        return out


# ── vulnerability matching ─────────────────────────────────────────────────
def _vulndb() -> list:
    global _vulndb_cache
    if _vulndb_cache is not None:
        return _vulndb_cache
    try:
        with open(VULNDB_PATH, "r", encoding="utf-8") as f:
            _vulndb_cache = json.load(f)
    except (OSError, ValueError):
        _vulndb_cache = []
    return _vulndb_cache


def _vkey(v: str) -> list:
    v = str(v or "").strip()
    if ":" in v:
        v = v.split(":", 1)[1]
    if "-" in v:
        v = v.split("-", 1)[0]
    out = []
    for part in re.split(r"[.~+_]", v):
        m = re.match(r"(\d+)(.*)", part)
        if m:
            out.append((1, int(m.group(1)), m.group(2)))
        elif part:
            out.append((0, 0, part))
    return out


def _vcmp(a: str, b: str) -> int:
    ka, kb = _vkey(a), _vkey(b)
    for x, y in zip(ka, kb):
        if x != y:
            return -1 if x < y else 1
    return (len(ka) > len(kb)) - (len(ka) < len(kb))


def _range_match(ver: str, rng: dict) -> bool:
    """Satu entry affected = konjungsi bound (lt/le/gt/ge/eq) atau legacy {op,ver}."""
    checks: list[bool] = []
    if "lt" in rng:
        checks.append(_vcmp(ver, str(rng["lt"])) < 0)
    if "le" in rng:
        checks.append(_vcmp(ver, str(rng["le"])) <= 0)
    if "gt" in rng:
        checks.append(_vcmp(ver, str(rng["gt"])) > 0)
    if "ge" in rng:
        checks.append(_vcmp(ver, str(rng["ge"])) >= 0)
    if "eq" in rng:
        checks.append(_vcmp(ver, str(rng["eq"])) == 0)
    if "op" in rng and "ver" in rng:
        c = _vcmp(ver, str(rng["ver"]))
        checks.append({"lt": c < 0, "le": c <= 0, "gt": c > 0,
                       "ge": c >= 0, "eq": c == 0}.get(str(rng["op"]), False))
    return bool(checks) and all(checks)


def _pkg_name(raw: str) -> str:
    return str(raw or "").split(":", 1)[0].strip().lower()


def match_vulns(packages: list) -> list[dict]:
    """Cocokkan paket terpasang ke vulndb. Versi tak terbaca → dilewati (tanpa FP)."""
    installed: dict[str, str] = {}
    for p in packages or []:
        if isinstance(p, dict):
            name, ver = p.get("name"), p.get("version")
        elif isinstance(p, str):
            parts = p.split()
            name, ver = (parts[0], parts[1]) if len(parts) > 1 else (parts[0], "")
        else:
            continue
        name = _pkg_name(name)
        if name and ver and name not in installed:
            installed[name] = str(ver)
    out = []
    seen = set()
    for entry in _vulndb():
        pkg = _pkg_name(entry.get("package", ""))
        if not pkg or pkg not in installed:
            continue
        ver = installed[pkg]
        affected = entry.get("affected") or []
        hit = False
        for rng in affected:
            if _range_match(ver, rng):
                hit = True
                break
        if not hit:
            continue
        key = (entry.get("cve"), pkg)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "cve": str(entry.get("cve") or "")[:32],
            "package": pkg,
            "installed": ver,
            "fixed": str(entry.get("fixed") or ""),
            "severity": str(entry.get("severity") or "medium").lower(),
            "title": str(entry.get("title") or "")[:256],
        })
    return out


def _store_vulns(endpoint_id: int, findings: list[dict]) -> None:
    now = time.time()
    with events.db(write=True) as c:
        ep = c.execute("SELECT hostname FROM edr_endpoints WHERE id=?",
                       (int(endpoint_id),)).fetchone()
        host = str(ep["hostname"] if ep else "endpoint-%s" % endpoint_id)[:128]
        for f in findings:
            c.execute(
                "INSERT INTO edr_vulns(ts,endpoint_id,cve,package,installed,fixed,severity,title,status) "
                "VALUES(?,?,?,?,?,?,?,?, 'open') "
                "ON CONFLICT(endpoint_id,cve,package) DO UPDATE SET installed=excluded.installed, "
                "fixed=excluded.fixed, severity=excluded.severity, title=excluded.title",
                (now, int(endpoint_id), f["cve"], f["package"], f["installed"],
                 f["fixed"], f["severity"], f["title"]))
            evidence = "host=%s package=%s installed=%s fixed=%s" % (
                host, f["package"], f["installed"], f["fixed"] or "-")
            if c.execute("SELECT 1 FROM findings WHERE vuln_id=? AND evidence=?",
                         (f["cve"], evidence)).fetchone():
                continue
            c.execute(
                "INSERT INTO findings(ts,vuln_id,title,finding,severity,agent,confidence,evidence,description) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (now, f["cve"], f["title"], None, str(f["severity"]).upper(),
                 "edr", 0.8, evidence,
                 "CVE %s pada paket %s versi %s; perbaiki ke %s." % (
                     f["cve"], f["package"], f["installed"], f["fixed"] or "versi tetap")))


# ── agent ingress ──────────────────────────────────────────────────────────
def register(key: str, info: dict) -> dict | None:
    build = build_by_key(key)
    if not build:
        return None
    _limit("t%d" % build["id"], TELEMETRY_PER_BUILD)
    eid = _upsert_endpoint(build, info or {})
    _update_inventory(eid, info or {})
    events.audit("edr", "EDR_ENDPOINT_ONLINE",
                 "#%d host=%s build=#%d" % (eid, str((info or {}).get("hostname") or "?")[:80],
                                            int(build["id"])))
    return {"ok": True, "endpoint_id": eid, "name": build["name"]}


def telemetry(key: str, payload: dict) -> dict | None:
    build = build_by_key(key)
    if not build:
        return None
    payload = payload or {}
    _limit("t%d" % build["id"], TELEMETRY_PER_BUILD)
    info = payload.get("info") or {}  # the agent puts host_id here, not at the top
    _limit("t%d %s" % (build["id"], str(info.get("host_id") or info.get("hostname") or "")[:128]),
           TELEMETRY_PER_HOST)
    eid = _upsert_endpoint(build, info)

    # The agent repeats a batch when it did not get our answer.
    batch = str(payload.get("batch_id") or "")[:64]
    if batch:
        with events.db() as c:
            if c.execute("SELECT 1 FROM edr_endpoints WHERE id=? AND last_batch=?",
                         (eid, batch)).fetchone():
                payload = {**payload, "fim": [], "files": [], "events": []}
    try:
        dropped = int(payload.get("dropped") or 0)
    except (TypeError, ValueError, OverflowError):
        dropped = 0
    if dropped > 0:
        events.audit("edr", "EDR_EVENTS_LOST", "#%d host=%s jumlah=%d" % (
            eid, str(info.get("hostname") or "?")[:80], min(dropped, 10 ** 9)))

    host = str(info.get("hostname") or info.get("host_id") or "unknown")[:128]
    source = "edr:%s" % host
    normalized: list[dict] = []

    # FIM
    fim_rows = []
    for ev in payload.get("fim") or []:
        if not isinstance(ev, dict) or not ev.get("path"):
            continue
        row = {
            "ts": ev.get("ts"), "path": str(ev.get("path"))[:1024],
            "change": str(ev.get("change") or "modify")[:16],
            "old_sha256": str(ev.get("old_sha256") or "")[:64],
            "new_sha256": str(ev.get("new_sha256") or "")[:64],
            "size": ev.get("size"), "user": str(ev.get("user") or "")[:128],
            "process": str(ev.get("process") or "")[:128],
        }
        fim_rows.append((siem.clamp_ts(row["ts"], time.time())[0], eid,
                         row["path"], row["change"], row["old_sha256"], row["new_sha256"],
                         row["size"], row["user"], row["process"]))
        normalized.append({"type": "fim", "host": host, **row})
        if row["change"] in ("create", "modify") and any(
                token in row["path"] for token in ("/etc/cron", "/var/spool/cron",
                                                   "/.ssh/authorized_keys", "/etc/systemd/")):
            sig = "persistence_cron" if "cron" in row["path"] else (
                "persistence_ssh_key" if "authorized_keys" in row["path"] else "persistence_systemd")
            normalized.append({"type": "behavior", "host": host, "signals": [sig],
                               "process": row["process"]})
        if row["change"] in ("create", "modify") and row["path"] == "/etc/ld.so.preload":
            normalized.append({"type": "behavior", "host": host,
                               "signals": ["ld_preload_write"], "process": row["process"]})
    if fim_rows:
        with events.db() as c:
            c.executemany(
                "INSERT INTO edr_fim(ts,endpoint_id,path,change,old_sha256,new_sha256,size,user,process) "
                "VALUES(?,?,?,?,?,?,?,?,?)", fim_rows)

    # rootkit indicators
    for ev in payload.get("rootkit") or []:
        if not isinstance(ev, dict):
            continue
        normalized.append({
            "type": "rootkit", "host": host,
            "indicator": str(ev.get("indicator") or "")[:32],
            "path": str(ev.get("path") or "")[:1024],
            "detail": str(ev.get("detail") or "")[:2048],
        })

    # file hashes (malware definitions)
    for ev in payload.get("files") or []:
        if not isinstance(ev, dict) or not ev.get("sha256"):
            continue
        normalized.append({"type": "file", "host": host,
                           "path": str(ev.get("path") or "")[:1024],
                           "sha256": str(ev.get("sha256"))[:64],
                           "size": ev.get("size")})

    # agent-supplied normalized events (auth/network/behavior)
    for ev in payload.get("events") or []:
        if isinstance(ev, dict):
            ev.setdefault("host", host)
            normalized.append(ev)

    findings, inventory_needed = _update_inventory(eid, info)

    result = siem.ingest(source, normalized, actor="edr")
    if batch:
        with events.db() as c:
            c.execute("UPDATE edr_endpoints SET last_batch=? WHERE id=?", (batch, eid))
    actions = take_actions(key, info)
    return {"ok": True, "endpoint_id": eid, "accepted": result["accepted"],
            "detections": result["detections"], "actions": actions,
            "vulns": findings, "inventory_needed": inventory_needed}


def take_actions(key: str, info: dict) -> list[dict]:
    build = build_by_key(key)
    if not build:
        return []
    host_id = str((info or {}).get("host_id") or (info or {}).get("hostname") or "")[:128]
    with events.db(write=True) as c:
        r = c.execute("SELECT id FROM edr_endpoints WHERE build_id=? AND host_id=?",
                      (int(build["id"]), host_id)).fetchone()
        if not r:
            return []
        eid = int(r["id"])
        cur = c.execute(
            "SELECT * FROM edr_actions WHERE endpoint_id=? AND status='approved' "
            "ORDER BY id ASC LIMIT 20", (eid,))
        rows = [dict(x) for x in cur.fetchall()]
        if rows:
            c.executemany("UPDATE edr_actions SET status='dispatched' WHERE id=?",
                          [(x["id"],) for x in rows])
    return rows


def action_result(key: str, action_id: int, result: dict) -> dict | None:
    build = build_by_key(key)
    if not build:
        return None
    with events.db(write=True) as c:
        r = c.execute(
            "SELECT a.* FROM edr_actions a JOIN edr_endpoints e ON e.id=a.endpoint_id "
            "WHERE a.id=? AND e.build_id=? LIMIT 1",
            (int(action_id), int(build["id"]))).fetchone()
        if not r:
            return None
        ok = bool((result or {}).get("ok"))
        detail = json.dumps(result or {}, ensure_ascii=False)[:4096]
        c.execute("UPDATE edr_actions SET status=?, result=?, done_ts=? WHERE id=?",
                  ("executed" if ok else "failed", detail, time.time(), int(action_id)))
    events.audit("edr", "EDR_ACTION_RESULT",
                 "#%d %s" % (int(action_id), "executed" if ok else "failed"))
    return {"ok": True}


# ── active response (HITL) ─────────────────────────────────────────────────
_ACTION_KINDS = {"block_ip", "unblock_ip", "disable_user", "enable_user",
                 "kill_process", "quarantine_file", "collect_artifacts",
                 "memory_dump"}
_PROTECTED_PREFIX = ("/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64",
                     "/boot", "/proc", "/sys", "/dev", "/var/lib/cakra")


def _validate_target(kind: str, target: str) -> None:
    if kind in ("block_ip", "unblock_ip"):
        ipaddress.ip_address(target)
    elif kind in ("disable_user", "enable_user"):
        if not re.match(r"^[A-Za-z0-9_.-]{1,32}$", target):
            raise ValueError("nama user tidak valid")
    elif kind == "kill_process":
        if re.fullmatch(r"\d{1,7}", target):
            if int(target) <= 1:
                raise ValueError("pid 0/1 tidak boleh dibunuh")
        elif not re.match(r"^[A-Za-z0-9_.@-]{1,64}$", target):
            raise ValueError("pid atau nama proses tidak valid")
    elif kind == "quarantine_file":
        if not target.startswith("/") or ".." in target or len(target) > 512:
            raise ValueError("path harus absolut dan tanpa '..'")
        if target.startswith(_PROTECTED_PREFIX):
            raise ValueError("path sistem dilindungi, karantina ditolak")
    elif kind in ("collect_artifacts", "memory_dump"):
        if len(target) > 200:
            raise ValueError("scope artefak terlalu panjang")


def queue_action(endpoint_id: int, kind: str, target: str,
                 actor: str = "operator") -> dict:
    kind = str(kind or "").strip().lower()
    target = str(target or "").strip()
    if kind not in _ACTION_KINDS:
        raise ValueError("jenis aksi tidak valid")
    _validate_target(kind, target)
    if not _endpoint(endpoint_id):
        raise ValueError("endpoint tidak ditemukan")
    with events.db() as c:
        cur = c.execute(
            "INSERT INTO edr_actions(ts,endpoint_id,kind,target,status,requested_by) "
            "VALUES(?,?,?,?, 'pending', ?)",
            (time.time(), int(endpoint_id), kind, target[:128], actor))
        aid = int(cur.lastrowid)
    events.audit(actor, "EDR_ACTION_PROPOSE",
                 "endpoint=#%d %s %s" % (int(endpoint_id), kind, target[:80]))
    return {"ok": True, "id": aid}


def approve_action(action_id: int, actor: str = "operator") -> dict:
    domain = None
    with events.db(write=True) as c:
        row = c.execute("SELECT kind, target FROM edr_actions WHERE id=? AND status='pending'",
                        (int(action_id),)).fetchone()
        if not row:
            raise ValueError("aksi tidak ditemukan atau sudah diproses")
        c.execute("UPDATE edr_actions SET status='approved', approved_by=? WHERE id=?",
                  (actor, int(action_id)))
        kind, target = str(row["kind"]), str(row["target"])
    # identity.set_disabled() opens events.db()/audit itself (and may block on LDAP),
    # so it must run AFTER the block above is closed — nesting deadlocked the
    # server (CAKRA-5 L24).
    if kind in ("disable_user", "enable_user"):
        from . import identity
        try:
            domain = identity.set_disabled(target, kind == "disable_user", actor=actor)
        except Exception as exc:
            domain = {"ok": False, "error": str(exc)[:300]}
        with events.db() as c:
            c.execute("UPDATE edr_actions SET domain_result=? WHERE id=?",
                      (json.dumps(domain, ensure_ascii=False)[:2000], int(action_id)))
    events.audit(actor, "EDR_ACTION_APPROVE", "#%d" % int(action_id))
    return {"ok": True, "domain": domain}


def cancel_action(action_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("UPDATE edr_actions SET status='cancelled' WHERE id=? AND status IN ('pending','approved')",
                  (int(action_id),))
    events.audit(actor, "EDR_ACTION_CANCEL", "#%d" % int(action_id))
    return {"ok": True}


def store_artifact(key: str, payload: dict) -> dict | None:
    build = build_by_key(key)
    if not build:
        return None
    _limit("a%d" % build["id"], ARTIFACTS_PER_BUILD)
    host_id = str((payload or {}).get("host_id") or (payload or {}).get("hostname") or "")[:128]
    with events.db(write=True) as c:
        row = c.execute("SELECT id FROM edr_endpoints WHERE build_id=? AND host_id=?",
                        (int(build["id"]), host_id)).fetchone()
        if not row:
            return None
        name = str((payload or {}).get("name") or "artifact")[:160]
        content_b64 = str((payload or {}).get("content_b64") or "")
        if content_b64:
            import base64
            try:
                raw = base64.b64decode(content_b64, validate=True)
            except (ValueError, TypeError):
                return None
            raw = raw[:4 * 1024 * 1024]
            digest = hashlib.sha256(raw).hexdigest()
            content = base64.b64encode(raw).decode("ascii")
            encoding = "b64"
            size = len(raw)
        else:
            content = str((payload or {}).get("content") or "")[:1024 * 1024]
            digest = hashlib.sha256(content.encode("utf-8", "replace")).hexdigest()
            encoding = "utf8"
            size = len(content)
        custody = json.dumps({
            "collected_by": "agent", "host": host_id,
            "sha256": digest, "encoding": encoding, "ts": time.time(),
        }, ensure_ascii=False)
        cur = c.execute(
            "INSERT INTO edr_artifacts(ts,endpoint_id,name,sha256,size,content,encoding,custody) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), int(row["id"]), name, digest, size, content, encoding, custody))
        aid = int(cur.lastrowid)
    events.audit("edr", "EDR_ARTIFACT", "#%d %s %s" % (aid, host_id, name))
    return {"ok": True, "id": aid, "sha256": digest}


def list_artifacts(limit: int = 100) -> list[dict]:
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT a.id,a.ts,a.endpoint_id,a.name,a.sha256,a.size,a.encoding,e.hostname "
            "FROM edr_artifacts a LEFT JOIN edr_endpoints e ON e.id=a.endpoint_id "
            "ORDER BY a.id DESC LIMIT ?", (siem.clamp_limit(limit, 100, 1000),)).fetchall()]
    return rows


def get_artifact(artifact_id: int) -> dict | None:
    with events.db() as c:
        row = c.execute("SELECT * FROM edr_artifacts WHERE id=?", (int(artifact_id),)).fetchone()
        return dict(row) if row else None


def list_actions(limit: int = 100) -> list[dict]:
    with events.db() as c:
        cur = c.execute(
            "SELECT a.*, e.hostname FROM edr_actions a "
            "LEFT JOIN edr_endpoints e ON e.id=a.endpoint_id ORDER BY a.id DESC LIMIT ?",
            (siem.clamp_limit(limit, 100, 1000),))
        return [dict(r) for r in cur.fetchall()]


# ── views ──────────────────────────────────────────────────────────────────
def list_fim(limit: int = 200) -> list[dict]:
    with events.db() as c:
        cur = c.execute(
            "SELECT f.*, e.hostname FROM edr_fim f "
            "LEFT JOIN edr_endpoints e ON e.id=f.endpoint_id ORDER BY f.id DESC LIMIT ?",
            (siem.clamp_limit(limit, 100, 1000),))
        return [dict(r) for r in cur.fetchall()]


def list_vulns(limit: int = 300) -> list[dict]:
    with events.db() as c:
        cur = c.execute(
            "SELECT v.*, e.hostname FROM edr_vulns v "
            "LEFT JOIN edr_endpoints e ON e.id=v.endpoint_id ORDER BY v.id DESC LIMIT ?",
            (siem.clamp_limit(limit, 100, 1000),))
        return [dict(r) for r in cur.fetchall()]


def delete_endpoint(endpoint_id: int, actor: str = "operator") -> dict:
    with events.db() as c:
        c.execute("DELETE FROM edr_endpoints WHERE id=?", (int(endpoint_id),))
        c.execute("DELETE FROM edr_inventory WHERE endpoint_id=?", (int(endpoint_id),))
        c.execute("DELETE FROM edr_fim WHERE endpoint_id=?", (int(endpoint_id),))
        c.execute("DELETE FROM edr_vulns WHERE endpoint_id=?", (int(endpoint_id),))
    with _VULN_LOCK:
        _VULN_SEEN.pop(int(endpoint_id), None)
    events.audit(actor, "EDR_ENDPOINT_DEL", "#%d" % int(endpoint_id))
    return {"ok": True}


def stats() -> dict:
    def count(sql: str, args=None) -> int:
        with events.db() as c:
            r = c.execute(sql, args or []).fetchone()
            return int(r[0] or 0) if r else 0
    now = time.time()
    return {
        "endpoints": count("SELECT COUNT(DISTINCT host_id) FROM edr_endpoints"),
        "online": count("SELECT COUNT(DISTINCT host_id) FROM edr_endpoints "
                        "WHERE last_seen>=?", [now - ENDPOINT_STALE]),
        "vulns": count("SELECT COUNT(*) FROM edr_vulns WHERE status='open'"),
        "fim": count("SELECT COUNT(*) FROM edr_fim"),
        "actions_pending": count("SELECT COUNT(*) FROM edr_actions WHERE status='pending'"),
        "builds": count("SELECT COUNT(*) FROM edr_builds"),
    }


def state(tenant: str | None = None) -> dict:
    return {
        "stats": stats(),
        "builds": list_builds(),
        "endpoints": list_endpoints(),
        "fim": list_fim(120),
        "vulns": list_vulns(160),
        "actions": list_actions(80),
        "allowlist": siem.list_allow(),
        "detections": siem.list_detections(limit=80, tenant=tenant),
    }
