[CmdletBinding()]
param(
    [string]$DbPath = "",
    [string]$PythonExe = "",
    [string]$EventType = "",
    [string]$PathLike = "",
    [double]$Interval = 0.5,
    [double]$SinceHours = 0,
    [int]$Limit = 20,
    [int]$Duration = 0,
    [switch]$Once,
    [switch]$Json
)

$ErrorActionPreference = 'Stop'

if (-not $DbPath) {
    $agent = Get-ChildItem -LiteralPath $env:LOCALAPPDATA -Directory -Filter 'CakraDlpAgent-*' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if (-not $agent) {
        throw "CakraDlpAgent-* not found under $env:LOCALAPPDATA"
    }
    $DbPath = Join-Path $agent.FullName 'state\visibility.db'
}

if (-not (Test-Path -LiteralPath $DbPath)) {
    throw "visibility.db not found: $DbPath"
}

if (-not $PythonExe) {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Python\pythoncore-3.14-64\python.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python313\python.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312\python.exe'),
        (Join-Path $env:ProgramFiles 'Python313\python.exe'),
        (Join-Path $env:ProgramFiles 'Python312\python.exe')
    )
    $PythonExe = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    if (-not $PythonExe) {
        $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
        if ($cmd) { $PythonExe = $cmd.Source }
    }
}

if (-not $PythonExe -or -not (Test-Path -LiteralPath $PythonExe)) {
    throw "Real python.exe not found. Pass -PythonExe explicitly."
}

$env:CAKRA_VIS_DB = $DbPath
$env:CAKRA_VIS_EVENT = $EventType
$env:CAKRA_VIS_PATH = $PathLike
$env:CAKRA_VIS_INTERVAL = $Interval.ToString([Globalization.CultureInfo]::InvariantCulture)
$env:CAKRA_VIS_SINCE = $SinceHours.ToString([Globalization.CultureInfo]::InvariantCulture)
$env:CAKRA_VIS_LIMIT = [string]$Limit
$env:CAKRA_VIS_DURATION = [string]$Duration
$env:CAKRA_VIS_ONCE = if ($Once) { '1' } else { '0' }
$env:CAKRA_VIS_JSON = if ($Json) { '1' } else { '0' }
$env:PYTHONIOENCODING = 'utf-8'

$code = @'
import json
import os
import sqlite3
import time
from datetime import datetime

db = os.environ["CAKRA_VIS_DB"]
event_type = os.environ.get("CAKRA_VIS_EVENT", "").strip()
path_like = os.environ.get("CAKRA_VIS_PATH", "").strip()
interval = max(0.2, float(os.environ.get("CAKRA_VIS_INTERVAL", "0.5")))
since_hours = max(0.0, float(os.environ.get("CAKRA_VIS_SINCE", "0")))
limit = max(1, int(os.environ.get("CAKRA_VIS_LIMIT", "20")))
duration = max(0, int(os.environ.get("CAKRA_VIS_DURATION", "0")))
once = os.environ.get("CAKRA_VIS_ONCE", "0") == "1"
as_json = os.environ.get("CAKRA_VIS_JSON", "0") == "1"

COLUMNS = "id, ts, event_type, user, pid, process_name, process_path, path, old_path, detail, sha256"

def clip(value, n=220):
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    return text if len(text) <= n else text[:n] + "..."

def detail_object(value):
    if not value:
        return {}
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}

def detail_command(value):
    if not value:
        return ""
    text = str(value)
    if text.startswith("cmdline="):
        text = text[len("cmdline="):]
        if " publisher=" in text:
            text = text.split(" publisher=", 1)[0]
    return text.strip()

def label(row):
    etype = str(row["event_type"] or "")
    pname = str(row["process_name"] or "")
    ppath = str(row["process_path"] or "")
    path = str(row["path"] or "")
    old = str(row["old_path"] or "")
    detail = row["detail"] or ""

    if etype == "user.activity":
        data = detail_object(detail)
        title = str(data.get("title") or "").strip()
        cls = str(data.get("window_class") or "").strip()
        if pname and title:
            return "%s - %s" % (pname, clip(title, 180))
        if pname:
            return "%s [%s]" % (pname, cls) if cls else pname
        return clip(title or cls or path, 180)

    if etype in ("user.idle", "user.active"):
        data = detail_object(detail)
        idle = data.get("idle_seconds")
        return "idle_seconds=%s" % idle if idle is not None else clip(detail, 120)

    if etype in ("process.start", "process.stop"):
        cmd = detail_command(detail)
        target = pname or ppath
        if cmd:
            return "%s | %s" % (target, clip(cmd, 180))
        return target or clip(ppath, 180)

    if etype == "file.rename":
        return "%s -> %s" % (old, path)

    if etype == "clipboard.change":
        return "clipboard://current | %s" % clip(detail, 160)

    target = path or old or ppath or pname
    return clip(target, 220)

def emit(row):
    if as_json:
        data = dict(row)
        try:
            data["ts_local"] = datetime.fromtimestamp(float(row["ts"])).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            data["ts_local"] = None
        print(json.dumps(data, ensure_ascii=False, default=str), flush=True)
        return
    try:
        ts = datetime.fromtimestamp(float(row["ts"])).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        ts = "????-??-?? ??:??:??"
    print("%8s %s %-16s user=%-20s pid=%-6s %s" % (
        row["id"], ts, row["event_type"], row["user"] or "",
        row["pid"] if row["pid"] is not None else "-", label(row)
    ), flush=True)

clauses = []
params = []
if event_type:
    clauses.append("event_type = ?")
    params.append(event_type)
if path_like:
    needle = "%" + path_like.lower() + "%"
    clauses.append("(lower(coalesce(path,'')) LIKE ? OR lower(coalesce(old_path,'')) LIKE ? OR lower(coalesce(process_path,'')) LIKE ? OR lower(coalesce(process_name,'')) LIKE ?)")
    params.extend([needle, needle, needle, needle])

where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""

con = sqlite3.connect(db, timeout=5)
con.row_factory = sqlite3.Row
con.execute("PRAGMA busy_timeout=5000")

try:
    if since_hours > 0:
        cutoff = time.time() - since_hours * 3600
        extra = "ts >= ?"
        sql = "SELECT %s FROM visibility_events%s%s ORDER BY id DESC LIMIT ?" % (
            COLUMNS, where_sql, (" AND " + extra) if where_sql else (" WHERE " + extra)
        )
        rows = con.execute(sql, (*params, cutoff, limit)).fetchall()
        rows = list(reversed(rows))
    else:
        rows = con.execute(
            "SELECT %s FROM visibility_events%s ORDER BY id DESC LIMIT ?" % (COLUMNS, where_sql),
            (*params, limit)
        ).fetchall()
        rows = list(reversed(rows))

    current_max = int(con.execute("SELECT coalesce(max(id),0) FROM visibility_events").fetchone()[0])
    last = current_max

    if not as_json:
        print("db: %s" % db)
        print("filter: event=%s path=%s" % (event_type or "*", path_like or "*"))
        print("--- latest %d ---" % len(rows), flush=True)
    for row in rows:
        emit(row)
        last = max(last, int(row["id"]))

    if once:
        raise SystemExit(0)

    if not as_json:
        print("--- following from id>%s (Ctrl+C) ---" % last, flush=True)

    deadline = time.monotonic() + duration if duration > 0 else None
    while True:
        sql = "SELECT %s FROM visibility_events%s%s ORDER BY id" % (
            COLUMNS,
            where_sql,
            (" AND id > ?" if where_sql else " WHERE id > ?")
        )
        fresh = con.execute(sql, (*params, last)).fetchall()
        for row in fresh:
            emit(row)
            last = max(last, int(row["id"]))
        if deadline is not None and time.monotonic() >= deadline:
            break
        time.sleep(interval)
except KeyboardInterrupt:
    pass
finally:
    con.close()
'@

$code | & $PythonExe -
