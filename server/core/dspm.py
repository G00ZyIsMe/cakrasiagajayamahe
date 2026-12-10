"""DSPM terarah — peta data sensitif pada repositori kritis.

Presisi dulu, cakupan kedua. Setiap detektor punya validasi struktural:
  - Private key  : header PEM nyata.
  - Cloud key    : prefix vendor (AWS/GitHub/Stripe/Slack/Google).
  - Kartu kredit : Luhn + BIN range + tolak digit seragam.
  - NIK          : 16 digit, kode provinsi valid, tanggal lahir valid.
  - Secret umum  : nama variabel sensitif + panjang + entropi, tolak placeholder.
  - Email massal : minimal 5 alamat dalam satu file (bukan satu alamat di dokumen).
  - Telepon ID   : prefix seluler Indonesia dengan batas kata.

Nilai sensitif TIDAK pernah disimpan utuh — hanya hash fingerprint + preview
teredaksi. Suppression per fingerprint bertahan saat repo dipindai ulang.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import math
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from datetime import datetime

from . import events, secret_config, siem, tenancy

_SCOPE = "dspm_repos"

_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build",
              "target", "venv", ".venv", "__pycache__", ".idea", ".vscode",
              "coverage", ".next", ".nuxt", ".cache", "bower_components"}
# Dir berisi fixture secret sintetis (unit test, drill) — diskip default supaya
# tidak jadi finding palsu. Bisa dimatikan per-repo via config scan_tests=true.
_SKIP_TEST_DIRS = {"tests", "test", "fixtures", "fixture", "testdata", "__tests__"}
_SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum",
               "cargo.lock", "poetry.lock", "composer.lock"}
_TEXT_EXT = {".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".conf", ".cfg",
             ".properties", ".xml", ".md", ".txt", ".py", ".js", ".mjs", ".cjs",
             ".ts", ".tsx", ".jsx", ".go", ".rb", ".php", ".java", ".kt", ".cs",
             ".sh", ".bash", ".zsh", ".ps1", ".sql", ".tf", ".tfvars", ".pem",
             ".key", ".crt", ".cer", ".csv", ".log", ".env.example", ".gradle"}
_NO_EXT_OK = {"dockerfile", "makefile", "jenkinsfile", "vagrantfile", "gemfile",
              "procfile", ".npmrc", ".pypirc", ".netrc", ".htpasswd"}
_MAX_SIZE = 1_500_000
_MAX_FILES = 8000
_DOC_EXT = {".docx", ".pdf"}
_PREVIEW = 180

_PATTERNS = [
    ("private_key", "critical", 0.99,
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("aws_access_key", "critical", 0.98,
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", "critical", 0.98,
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("stripe_live_key", "critical", 0.98,
     re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("slack_token", "critical", 0.97,
     re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("google_api_key", "high", 0.90,
     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt_token", "high", 0.85,
     re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
]
_SECRET_ASSIGN = re.compile(
    r"(?i)\b(api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|"
    r"auth[_-]?token|password|passwd|private[_-]?key)\b\s*[:=]\s*"
    r"[\"']?([A-Za-z0-9_\-./+=]{20,})[\"']?")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_ID = re.compile(r"(?<![\d+])(?:\+62|62|0)8[1-9][0-9]{6,11}(?![\d])")
_CC_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_NIK = re.compile(r"(?<!\d)\d{16}(?!\d)")
_PLACEHOLDER = re.compile(
    r"(?i)(example|contoh|sample|dummy|placeholder|changeme|change_me|your[_-]?"
    r"(?:key|token|secret|password)|xxx+|test[_-]?(?:key|token)|<[^>]+>|"
    r"replace[_-]?me|insert[_-]?here|todo)")

_STOP = threading.Event()


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dspm_repos(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, name TEXT,
              path TEXT UNIQUE, enabled INTEGER DEFAULT 1, note TEXT,
              tenant_id TEXT NOT NULL DEFAULT 'default',
              kind TEXT NOT NULL DEFAULT 'local', config_json TEXT DEFAULT '{}');
            CREATE TABLE IF NOT EXISTS dspm_scans(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, repo_id INTEGER,
              status TEXT, files_scanned INTEGER DEFAULT 0,
              findings_count INTEGER DEFAULT 0, suppressed_count INTEGER DEFAULT 0,
              duration REAL, error TEXT, finished REAL,
              tenant_id TEXT NOT NULL DEFAULT 'default');
            CREATE TABLE IF NOT EXISTS dspm_findings(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, scan_id INTEGER,
              repo_id INTEGER, path TEXT, line INTEGER, kind TEXT,
              severity TEXT, confidence REAL, fingerprint TEXT UNIQUE,
              preview TEXT, status TEXT DEFAULT 'open', updated REAL,
              tenant_id TEXT NOT NULL DEFAULT 'default');
            CREATE INDEX IF NOT EXISTS idx_dspm_find_repo ON dspm_findings(repo_id);
            CREATE INDEX IF NOT EXISTS idx_dspm_find_status ON dspm_findings(status);
            """
        )
        for tbl in ("dspm_repos", "dspm_scans", "dspm_findings"):
            tenancy.ensure_column(c, tbl)
        cols = {str(r[1]) for r in c.execute("PRAGMA table_info(dspm_repos)")}
        if "kind" not in cols:
            c.execute("ALTER TABLE dspm_repos ADD COLUMN kind TEXT NOT NULL DEFAULT 'local'")
        if "config_json" not in cols:
            c.execute("ALTER TABLE dspm_repos ADD COLUMN config_json TEXT DEFAULT '{}'")
        secret_config.migrate(c, "dspm_repos", _SCOPE)
        if "scan_interval" not in cols:
            c.execute("ALTER TABLE dspm_repos ADD COLUMN scan_interval INTEGER DEFAULT 0")
        if "last_scan" not in cols:
            c.execute("ALTER TABLE dspm_repos ADD COLUMN last_scan REAL")


# ── detektor ───────────────────────────────────────────────────────────────
def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _luhn(digits: str) -> bool:
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) == 1:
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _nik_valid(digits: str) -> bool:
    if len(digits) != 16 or not digits.isdigit():
        return False
    prov = int(digits[:2])
    if not 11 <= prov <= 94:
        return False
    day = int(digits[6:8])
    month = int(digits[8:10])
    if day > 40:  # perempuan: tanggal + 40
        day -= 40
    if not (1 <= day <= 31 and 1 <= month <= 12):
        return False
    year = int(digits[10:12])
    if not 0 <= year <= 99:
        return False
    return True


def _redact(value: str) -> str:
    v = str(value or "")
    if len(v) <= 8:
        return "***"
    return "%s…%s" % (v[:4], v[-4:])


def _fingerprint(repo_id: int, kind: str, value: str) -> str:
    return hashlib.sha256(("%d|%s|%s" % (repo_id, kind, value)).encode(
        "utf-8", "replace")).hexdigest()


def _detect_line(line: str):
    """Yield (kind, severity, confidence, value) untuk satu baris teks."""
    seen_spans = []
    for kind, sev, conf, rx in _PATTERNS:
        for m in rx.finditer(line):
            val = m.group(0)
            if kind == "private_key":
                val = "PRIVATE_KEY_HEADER"
            yield kind, sev, conf, val
            seen_spans.append((m.start(), m.end()))

    # NIK dulu (struktur 16 digit) supaya tidak salah diklaim sebagai kartu kredit.
    nik_spans = []
    for m in _NIK.finditer(line):
        if _nik_valid(m.group(0)):
            yield "nik_id", "high", 0.90, m.group(0)
            nik_spans.append((m.start(), m.end()))

    for m in _CC_CANDIDATE.finditer(line):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if len(digits) < 13 or len(digits) > 19:
            continue
        if any(a <= m.start() < b for a, b in nik_spans):
            continue
        if not digits[0] in "23456":
            continue
        if _luhn(digits):
            yield "credit_card", "critical", 0.95, digits

    for m in _SECRET_ASSIGN.finditer(line):
        val = m.group(2)
        if _PLACEHOLDER.search(val) or _PLACEHOLDER.search(line[:m.start(2)]):
            continue
        ent = _entropy(val)
        if len(val) < 24 or ent < 4.0:
            continue
        sev = "high" if ent >= 4.5 and len(val) >= 32 else "medium"
        yield "generic_secret", sev, 0.80, val


def _scan_text(repo_id: int, path: str, rel: str, text: str) -> list[dict]:
    findings = []
    emails = []
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        for kind, sev, conf, val in _detect_line(line):
            findings.append({
                "kind": kind, "severity": sev, "confidence": conf,
                "value": val, "line": i,
                "preview": line.strip()[: _PREVIEW].replace(val, _redact(val))[: _PREVIEW],
            })
        for m in _EMAIL.finditer(line):
            if len(emails) < 50:
                emails.append((m.group(0), i))
        for m in _PHONE_ID.finditer(line):
            findings.append({
                "kind": "phone_id", "severity": "medium", "confidence": 0.75,
                "value": m.group(0), "line": i,
                "preview": line.strip()[: _PREVIEW].replace(m.group(0), _redact(m.group(0))),
            })
    if len(emails) >= 5:
        vals = sorted({e[0].lower() for e in emails})
        findings.append({
            "kind": "email_bulk", "severity": "medium", "confidence": 0.70,
            "value": ",".join(vals[:50]), "line": emails[0][1],
            "preview": "±%d alamat email (contoh: %s)" % (
                len(vals), _redact(vals[0])),
        })
    return findings


# ── pembacaan file (teks, DOCX, PDF) ───────────────────────────────────────
def _read_docx(path: str) -> str:
    try:
        with zipfile.ZipFile(path) as z:
            info = z.getinfo("word/document.xml")
            if info.file_size > _MAX_SIZE:
                return ""
            xml = z.read("word/document.xml")[:_MAX_SIZE].decode("utf-8", "replace")
    except (KeyError, zipfile.BadZipFile, OSError):
        return ""
    text = re.sub(r"</w:p>", "\n", xml)
    text = re.sub(r"<[^>]+>", " ", text)
    return html.unescape(re.sub(r"[ \t]+", " ", text))


def _pdf_unescape(raw: bytes) -> str:
    raw = raw.replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
    return raw.decode("latin-1", "replace")


def _read_pdf(path: str) -> str:
    try:
        with open(path, "rb") as f:
            data = f.read(_MAX_SIZE)
    except OSError:
        return ""
    if not data.startswith(b"%PDF"):
        return ""
    out: list[str] = []
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        chunk = m.group(1).strip(b"\r\n")
        try:
            chunk = zlib.decompress(chunk)
        except zlib.error:
            pass
        for t in re.finditer(rb"\((?:\\.|[^\\)])*\)\s*Tj", chunk):
            out.append(_pdf_unescape(t.group(0).split(b"(", 1)[1].rsplit(b")", 1)[0]))
        for t in re.finditer(rb"\[(.*?)\]\s*TJ", chunk, re.S):
            for part in re.finditer(rb"\((?:\\.|[^\\)])*\)", t.group(1)):
                out.append(_pdf_unescape(part.group(0)[1:-1]))
    return "\n".join(out)


def _read_file(path: str) -> str:
    ext = os.path.splitext(path.lower())[1]
    if ext == ".docx":
        return _read_docx(path)
    if ext == ".pdf":
        return _read_pdf(path)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(_MAX_SIZE)
    except OSError:
        return ""


# ── scanner ────────────────────────────────────────────────────────────────
def _iter_files(root: str, scan_tests: bool = False):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in _SKIP_DIRS
                       and not d.startswith(".")
                       and (scan_tests or d.lower() not in _SKIP_TEST_DIRS)]
        for name in filenames:
            if count >= _MAX_FILES:
                return
            low = name.lower()
            if low in _SKIP_FILES or low.endswith((".min.js", ".min.css", ".map")):
                continue
            ext = os.path.splitext(low)[1]
            if ext not in _TEXT_EXT and ext not in _DOC_EXT and low not in _NO_EXT_OK:
                continue
            p = os.path.join(dirpath, name)
            try:
                if os.path.islink(p) or os.path.getsize(p) > _MAX_SIZE:
                    continue
            except OSError:
                continue
            count += 1
            yield p, os.path.relpath(p, root)


def _insert_finding(scan_id: int, repo_id: int, f: dict,
                    tenant: str = "default") -> tuple[bool, bool]:
    fp = _fingerprint(repo_id, f["kind"], str(f["value"]))
    now = time.time()
    with events.db() as c:
        cur = c.execute(
            "INSERT OR IGNORE INTO dspm_findings(ts,scan_id,repo_id,path,line,kind,"
            "severity,confidence,fingerprint,preview,status,updated,tenant_id) "
            "VALUES(?,?,?,?,?,?,?,?,?,?, 'open',?,?)",
            (now, scan_id, repo_id, f["path"], f["line"], f["kind"], f["severity"],
             f["confidence"], fp, f["preview"][: _PREVIEW], now,
             tenancy.normalize(tenant)))
        inserted = cur.rowcount > 0
        if not inserted:
            r = c.execute("SELECT status FROM dspm_findings WHERE fingerprint=?",
                          (fp,)).fetchone()
            if r and r["status"] == "suppressed":
                return False, True
            c.execute(
                "UPDATE dspm_findings SET scan_id=?, line=?, confidence=?, "
                "updated=? WHERE fingerprint=?",
                (scan_id, f["line"], f["confidence"], now, fp))
    return inserted, False


def _emit_siem(repo: dict, f: dict, tenant: str = "default") -> None:
    if f["severity"] not in ("critical", "high") or f["confidence"] < 0.9:
        return
    ev = {
        "ts": time.time(),
        "type": "dspm",
        "path": "%s/%s" % (repo["name"], f["path"]),
        "detail": "%s di %s:%d" % (f["kind"], f["path"], f["line"]),
        "severity": f["severity"],
        "risk_score": int(round(f["confidence"] * 100)),
        "status": "open",
        "signals": {"kind": f["kind"], "repo": repo["name"],
                    "confidence": f["confidence"], "line": f["line"]},
    }
    tenant = tenancy.normalize(tenant)
    src = "%s/dspm" % tenant
    with events.db(write=True) as c:
        if not c.execute("SELECT 1 FROM siem_sources WHERE name=?", (src,)).fetchone():
            c.execute(
                "INSERT INTO siem_sources(ts,name,kind,token,enabled,note,tenant_id) "
                "VALUES(?,?,?,NULL,1,?,?)",
                (time.time(), src, "dspm",
                 "DSPM scanner", tenant))
    try:
        siem.ingest(src, [ev], actor="dspm", tenant=tenant)
    except Exception as exc:
        events.audit("dspm", "DSPM_SIEM_ERROR", str(exc)[:240])


def _gh_json(url: str, token: str = "") -> dict:
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "Cakra-DSPM/1.0"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read(4_000_000).decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as e:
        raise ValueError("GitHub HTTP %s: %s" % (
            e.code, e.read(500).decode("utf-8", "replace")))
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise ValueError("GitHub %s: %s" % (type(e).__name__, str(e)[:240]))


def _iter_github(repo: dict):
    try:
        cfg = repo.get("config") or secret_config.unseal(
            secret_config.loads(repo.get("config_json")), _SCOPE)
    except ValueError:
        cfg = {}
    owner = str(cfg.get("owner") or "").strip()
    name = str(cfg.get("repo") or "").strip()
    branch = str(cfg.get("branch") or "HEAD").strip()
    token = str(cfg.get("token") or "").strip()
    if not owner or not name:
        raise ValueError("config github butuh owner dan repo")
    api = "https://api.github.com/repos/%s/%s" % (
        urllib.parse.quote(owner), urllib.parse.quote(name))
    if branch in ("", "HEAD"):
        branch = str(_gh_json(api, token).get("default_branch") or "main")
    tree = _gh_json(api + "/git/trees/%s?recursive=1" % urllib.parse.quote(branch), token)
    count = 0
    for item in tree.get("tree") or []:
        if item.get("type") != "blob" or count >= _MAX_FILES:
            continue
        path = str(item.get("path") or "")
        low = path.lower()
        ext = os.path.splitext(low)[1]
        if ext not in _TEXT_EXT and low.rsplit("/", 1)[-1] not in _NO_EXT_OK:
            continue
        if low.endswith((".min.js", ".min.css", ".map")) or low in _SKIP_FILES:
            continue
        if int(item.get("size") or 0) > _MAX_SIZE:
            continue
        blob = _gh_json(api + "/git/blobs/%s" % urllib.parse.quote(str(item["sha"])), token)
        try:
            raw = base64.b64decode(str(blob.get("content") or "").replace("\n", ""))
            text = raw.decode("utf-8", "replace")
        except (ValueError, TypeError):
            continue
        count += 1
        yield text, path


def _scan_worker(scan_id: int, repo: dict) -> None:
    started = time.time()
    files = 0
    inserted = 0
    suppressed = 0
    error = ""
    try:
        kind = str(repo.get("kind") or "local")
        try:
            _cfg = json.loads(repo.get("config_json") or "{}")
        except Exception:
            _cfg = {}
        scan_tests = bool(_cfg.get("scan_tests"))
        items = _iter_github(repo) if kind == "github" else (
            (path, rel) for path, rel in _iter_files(repo["path"], scan_tests))
        for path, rel in items:
            files += 1
            text = _read_file(path) if kind == "local" else str(path)
            for f in _scan_text(int(repo["id"]), rel, rel, text):
                f["path"] = rel
                new, sup = _insert_finding(scan_id, int(repo["id"]), f,
                                           repo.get("tenant_id") or "default")
                if sup:
                    suppressed += 1
                elif new:
                    inserted += 1
                    _emit_siem(repo, f, repo.get("tenant_id") or "default")
            if files % 100 == 0:
                with events.db() as c:
                    c.execute("UPDATE dspm_scans SET files_scanned=? WHERE id=?",
                              (files, scan_id))
            if _STOP.is_set():
                error = "dihentikan"
                break
    except Exception as exc:
        error = "%s: %s" % (type(exc).__name__, str(exc)[:300])
    with events.db() as c:
        c.execute(
            "UPDATE dspm_scans SET status=?, files_scanned=?, findings_count=?, "
            "suppressed_count=?, duration=?, error=?, finished=? WHERE id=?",
            ("done" if not error else "error", files, inserted, suppressed,
             round(time.time() - started, 2), error, time.time(), scan_id))
    events.audit("dspm", "DSPM_SCAN_DONE",
                 "#%d repo=%s files=%d new=%d suppressed=%d err=%s" % (
                     scan_id, repo["name"], files, inserted, suppressed, bool(error)))


def start_scan(repo_id: int, actor: str = "operator",
               tenant: str | None = None) -> dict:
    repo = get_repo(repo_id, tenant)
    if not repo:
        raise ValueError("repo tidak ditemukan")
    kind = str(repo.get("kind") or "local")
    if kind == "local" and not os.path.isdir(repo["path"]):
        raise ValueError("path repo tidak bisa dibaca: %s" % repo["path"])
    with events.db(write=True) as c:
        running = c.execute(
            "SELECT id FROM dspm_scans WHERE repo_id=? AND status='running' LIMIT 1",
            (int(repo_id),)).fetchone()
        if running:
            return {"ok": True, "scan_id": int(running["id"]), "already_running": True}
        cur = c.execute(
            "INSERT INTO dspm_scans(ts,repo_id,status,tenant_id) "
            "VALUES(?,?, 'running',?)",
            (time.time(), int(repo_id), repo.get("tenant_id") or "default"))
        scan_id = int(cur.lastrowid)
    with events.db() as c:
        c.execute("UPDATE dspm_repos SET last_scan=? WHERE id=?",
                  (time.time(), int(repo_id)))
    threading.Thread(target=_scan_worker, args=(scan_id, repo), daemon=True).start()
    events.audit(actor, "DSPM_SCAN_START", "#%d repo=%s" % (scan_id, repo["name"]))
    return {"ok": True, "scan_id": scan_id}


def set_schedule(repo_id: int, seconds: int, actor: str = "operator",
                 tenant: str | None = None) -> dict:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        c.execute("UPDATE dspm_repos SET scan_interval=? WHERE id=?%s" % w,
                  [max(0, int(seconds or 0)), int(repo_id), *args])
    events.audit(actor, "DSPM_SCHEDULE", "#%d interval=%ss" % (
        int(repo_id), max(0, int(seconds or 0))))
    return {"ok": True, "scan_interval": max(0, int(seconds or 0))}


def scheduler_tick() -> dict:
    started = []
    now = time.time()
    for repo in list_repos(None):
        interval = int(repo.get("scan_interval") or 0)
        if interval <= 0:
            continue
        last = float(repo.get("last_scan") or 0)
        if last and now - last < interval:
            continue
        try:
            out = start_scan(int(repo["id"]), actor="scheduler")
            started.append({"id": repo["id"], "scan_id": out.get("scan_id")})
        except Exception as exc:
            events.audit("scheduler", "DSPM_SCHEDULE_ERROR",
                         "#%s %s" % (repo.get("id"), str(exc)[:200]))
    return {"ok": True, "started": started}


# ── repo & findings ────────────────────────────────────────────────────────
def add_repo(name: str, path: str, note: str = "", actor: str = "operator",
             tenant: str = "default", kind: str = "local",
             config: dict | None = None, scan_interval: int = 0) -> dict:
    name = str(name or "").strip()[:128]
    kind = str(kind or "local").strip().lower()
    if kind not in ("local", "github"):
        raise ValueError("kind repo harus local atau github")
    path = os.path.abspath(os.path.expanduser(str(path or "").strip()))
    if kind == "local":
        if not path:
            raise ValueError("path wajib untuk repo lokal")
        if not os.path.isdir(path):
            raise ValueError("path bukan direktori: %s" % path)
    else:
        cfg = config or {}
        if not cfg.get("owner") or not cfg.get("repo"):
            raise ValueError("config github wajib owner dan repo")
        path = path or ("github://%s/%s" % (cfg["owner"], cfg["repo"]))
    with events.db() as c:
        try:
            cur = c.execute(
                "INSERT INTO dspm_repos(ts,name,path,enabled,note,tenant_id,kind,"
                "config_json,scan_interval) VALUES(?,?,?,1,?,?,?,?,?)",
                (time.time(), name, path, str(note or "")[:256],
                 tenancy.normalize(tenant), kind,
                 secret_config.dumps(secret_config.seal(config or {}, _SCOPE)),
                 max(0, int(scan_interval or 0))))
            rid = int(cur.lastrowid)
        except sqlite3.IntegrityError:
            raise ValueError("repo dengan path itu sudah terdaftar")
    events.audit(actor, "DSPM_REPO_ADD", "#%d %s %s %s" % (rid, name, path, kind))
    return {"ok": True, "id": rid}


def delete_repo(repo_id: int, actor: str = "operator",
                tenant: str | None = None) -> dict:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        c.execute("DELETE FROM dspm_findings WHERE repo_id=?%s" % w, [int(repo_id), *args])
        c.execute("DELETE FROM dspm_repos WHERE id=?%s" % w, [int(repo_id), *args])
    events.audit(actor, "DSPM_REPO_DEL", "#%d" % int(repo_id))
    return {"ok": True}


def get_repo(repo_id: int, tenant: str | None = None) -> dict | None:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        r = c.execute("SELECT * FROM dspm_repos WHERE id=?%s" % w,
                      [int(repo_id), *args]).fetchone()
        return dict(r) if r else None


def list_repos(tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        out = []
        for r in c.execute(
                "SELECT * FROM dspm_repos WHERE 1=1%s ORDER BY id DESC LIMIT 100" % w,
                args).fetchall():
            d = dict(r)
            last = c.execute(
                "SELECT id,ts,status,files_scanned,findings_count FROM dspm_scans "
                "WHERE repo_id=? ORDER BY id DESC LIMIT 1", (int(r["id"]),)).fetchone()
            d["last_scan"] = dict(last) if last else None
            d["config_json"] = json.dumps(secret_config.mask(
                secret_config.loads(d.get("config_json")), _SCOPE), ensure_ascii=False)
            out.append(d)
        return out


def list_scans(limit: int = 30, tenant: str | None = None) -> list[dict]:
    w, args = tenancy.tenant_where("s.tenant_id", tenant)
    with events.db() as c:
        return [dict(r) for r in c.execute(
            "SELECT s.*, s.files_scanned AS files, s.findings_count AS findings, "
            "r.name AS repo_name FROM dspm_scans s "
            "LEFT JOIN dspm_repos r ON r.id=s.repo_id "
            "WHERE 1=1%s ORDER BY s.id DESC LIMIT ?" % w,
            [*args, int(limit)]).fetchall()]


def list_findings(limit: int = 200, status: str = "", repo_id: int = 0,
                  tenant: str | None = None) -> list[dict]:
    q = "SELECT f.*, r.name AS repo_name FROM dspm_findings f " \
        "LEFT JOIN dspm_repos r ON r.id=f.repo_id WHERE 1=1"
    args: list = []
    w, wargs = tenancy.tenant_where("f.tenant_id", tenant)
    q += w
    args.extend(wargs)
    if status:
        q += " AND f.status=?"
        args.append(status)
    if repo_id:
        q += " AND f.repo_id=?"
        args.append(int(repo_id))
    q += " ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 " \
         "WHEN 'medium' THEN 2 ELSE 3 END, f.id DESC LIMIT ?"
    args.append(int(limit))
    with events.db() as c:
        return [dict(r) for r in c.execute(q, args).fetchall()]


def suppress_finding(finding_id: int, actor: str = "operator",
                     tenant: str | None = None) -> dict:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        c.execute("UPDATE dspm_findings SET status='suppressed', updated=? "
                  "WHERE id=?%s" % w, [time.time(), int(finding_id), *args])
    events.audit(actor, "DSPM_FINDING_SUPPRESS", "#%d" % int(finding_id))
    return {"ok": True}


def stats(tenant: str | None = None) -> dict:
    w, args = tenancy.tenant_where("tenant_id", tenant)
    with events.db() as c:
        def one(sql, extra=()):
            return int(c.execute(sql + w, [*extra, *args]).fetchone()[0])
        open_total = one("SELECT COUNT(*) FROM dspm_findings WHERE status='open'")
        critical = one("SELECT COUNT(*) FROM dspm_findings WHERE status='open' "
                       "AND severity='critical'")
        high = one("SELECT COUNT(*) FROM dspm_findings WHERE status='open' "
                   "AND severity='high'")
        repos = one("SELECT COUNT(*) FROM dspm_repos WHERE 1=1")
        scans = one("SELECT COUNT(*) FROM dspm_scans WHERE 1=1")
    return {"open": open_total, "critical": critical, "high": high,
            "repos": repos, "scans": scans}


def state(tenant: str | None = None) -> dict:
    return {"stats": stats(tenant), "repos": list_repos(tenant),
            "scans": list_scans(20, tenant), "findings": list_findings(150, tenant=tenant),
            "schedule": [{"id": r["id"], "name": r["name"],
                          "scan_interval": r.get("scan_interval") or 0,
                          "last_scan": r.get("last_scan")}
                         for r in list_repos(tenant) if int(r.get("scan_interval") or 0) > 0]}
