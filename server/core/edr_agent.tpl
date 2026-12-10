#!/usr/bin/env python3
"""CAKRA SIAGA EDR agent — inventory, FIM, auth log, rootkit checks,
active-response executor. Stdlib only, Python 3.8+.

Dibangun oleh panel; kunci agent tertanam di file ini.
Jalankan sebagai root untuk FIM penuh dan active response.
"""
import base64
import hashlib
import io
import json
import os
import platform
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile

SERVER_URL = "{{SERVER_URL}}".rstrip("/")
AGENT_KEY = "{{AGENT_KEY}}"
AGENT_NAME = "{{AGENT_NAME}}"
INTERVAL = int("{{INTERVAL}}")
WATCH_PATHS = json.loads(r'''{{WATCH_PATHS}}''')
LOG_PATHS = json.loads(r'''{{LOG_PATHS}}''')
ENABLE_RESPONSE = {{ENABLE_RESPONSE}}
AGENT_VERSION = "1.2"

_KNOWN_ROOTKIT_PATHS = (
    "/usr/lib/libprocesshider.so",
    "/usr/local/lib/libprocesshider.so",
    "/lib/libprocesshider.so",
    "/usr/lib/libjdkstat.so",
    "/dev/.udev/rules.d/root.rules",
)
_PKG_MANAGERS = {"apt", "apt-get", "dpkg", "yum", "dnf", "rpm", "pacman", "snapd", "apk"}
QUARANTINE_DIR = "/var/lib/cakra/quarantine"
_PROTECTED = ("/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/boot",
              "/proc", "/sys", "/dev", "/var/lib/cakra")
_MAX_ARTIFACT = 900 * 1024


def _req(path, data=None, method=None):
    headers = {"Content-Type": "application/json", "X-Agent-Key": AGENT_KEY,
               "User-Agent": "GarudaEDR/" + AGENT_VERSION}
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(
        SERVER_URL + path, data=body, headers=headers,
        method=method or ("POST" if body is not None else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        return e.code, {}
    except Exception:
        return 0, {}


def _host_id():
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                val = f.read().strip()
            if val:
                return val[:64]
        except OSError:
            continue
    seed = platform.node() + platform.machine() + str(os.getuid() if hasattr(os, "getuid") else "")
    return hashlib.sha256(seed.encode()).hexdigest()[:32]


def _local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ""


def _mem_mb():
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return 0


def _disks():
    out = []
    for mount in ("/", "/home", "/var", "/var/log", "/tmp"):
        try:
            u = shutil.disk_usage(mount)
            out.append({"mount": mount, "total": u.total, "used": u.used, "free": u.free})
        except OSError:
            continue
    return out[:5]


def _run(cmd, timeout=25):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return p.stdout or ""
    except Exception:
        return ""


def _packages():
    out = []
    if shutil.which("dpkg-query"):
        for line in _run("dpkg-query -W -f='${Package} ${Version}\\n'").splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                out.append({"name": parts[0], "version": parts[1]})
    elif shutil.which("rpm"):
        for line in _run("rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\\n'").splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                out.append({"name": parts[0], "version": parts[1]})
    elif shutil.which("apk"):
        for line in _run("apk info -v").splitlines():
            parts = line.split("-", 1)
            if len(parts) == 2:
                out.append({"name": parts[0], "version": parts[1]})
    return out[:6000]


_PKG_REFRESH = 600
_pkg_cache = {"at": 0.0, "list": [], "hash": ""}


def _inventory(full):
    """Package list for the panel. Read once per 10 minutes; the list itself is only
    sent when `full`, otherwise just its hash."""
    now = time.monotonic()
    if not _pkg_cache["list"] or now - _pkg_cache["at"] >= _PKG_REFRESH:
        items = _packages()
        if items:
            _pkg_cache["list"] = items
            _pkg_cache["hash"] = hashlib.sha256(
                json.dumps(items, sort_keys=True).encode("utf-8")).hexdigest()
        _pkg_cache["at"] = now
    out = {"packages_hash": _pkg_cache["hash"]}
    if full:
        out["packages"] = _pkg_cache["list"]
    return out


def _info(full=True):
    info = {
        "host_id": _host_id(),
        "hostname": platform.node() or "unknown",
        "os": platform.system() + " " + platform.release(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "ip": _local_ip(),
        "cpu": os.cpu_count() or 1,
        "mem_mb": _mem_mb(),
        "disks": _disks(),
        "agent_version": AGENT_VERSION,
        "agent_name": AGENT_NAME,
    }
    info.update(_inventory(full))
    return info


def _pkg_manager_active():
    """Attribusi FIM ke package-manager bila sedang berjalan (pengurang FP)."""
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open("/proc/%s/comm" % pid, "r", encoding="utf-8") as f:
                    name = f.read().strip().lower()
            except OSError:
                continue
            if name in _PKG_MANAGERS:
                return name
    except OSError:
        pass
    return ""


def _hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _walk_fim():
    snap = {}
    for base in WATCH_PATHS:
        if not os.path.exists(base):
            continue
        if os.path.isfile(base):
            files = [base]
        else:
            files = []
            for root, dirs, names in os.walk(base):
                dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules", "cache")]
                for name in names:
                    files.append(os.path.join(root, name))
                    if len(files) >= 20000:
                        break
                if len(files) >= 20000:
                    break
        for path in files:
            try:
                st = os.stat(path)
                if st.st_size > 8 * 1024 * 1024:
                    continue
                snap[path] = {"sha": _hash_file(path), "size": st.st_size,
                              "mtime": int(st.st_mtime)}
            except OSError:
                continue
    return snap


def _fim_changes(old, new, proc):
    events = []
    for path, cur in new.items():
        prev = old.get(path)
        if not prev:
            events.append({"path": path, "change": "create", "old_sha256": "",
                           "new_sha256": cur["sha"], "size": cur["size"],
                           "process": proc, "user": ""})
        elif prev.get("sha") != cur["sha"]:
            events.append({"path": path, "change": "modify",
                           "old_sha256": prev.get("sha", ""), "new_sha256": cur["sha"],
                           "size": cur["size"], "process": proc, "user": ""})
    for path, prev in old.items():
        if path not in new:
            events.append({"path": path, "change": "delete",
                           "old_sha256": prev.get("sha", ""), "new_sha256": "",
                           "size": 0, "process": proc, "user": ""})
    return events[:400]


def _rootkit():
    out = []
    preload = "/etc/ld.so.preload"
    if os.path.exists(preload):
        try:
            with open(preload, "r", encoding="utf-8", errors="replace") as f:
                content = f.read().strip()
            if content:
                out.append({"indicator": "ld_preload", "path": preload,
                            "detail": content[:512]})
        except OSError:
            pass
    for path in _KNOWN_ROOTKIT_PATHS:
        if os.path.exists(path):
            out.append({"indicator": "known_path", "path": path, "detail": ""})
    return out


def _read_logs(state):
    events = []
    offsets = state.get("log_offsets") or {}
    for path in LOG_PATHS:
        try:
            size = os.path.getsize(path)
            offset = int(offsets.get(path, 0))
            if offset > size:
                offset = 0
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                data = f.read(131072)
                offsets[path] = f.tell()
            for line in data.splitlines():
                m = re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+) port", line)
                if m:
                    events.append({"type": "auth", "action": "fail", "user": m.group(1),
                                   "src_ip": m.group(2), "service": "ssh", "ts": time.time()})
                    continue
                m = re.search(r"Accepted password for (\S+) from (\S+) port", line)
                if m:
                    events.append({"type": "auth", "action": "success", "user": m.group(1),
                                   "src_ip": m.group(2), "service": "ssh", "ts": time.time()})
        except OSError:
            continue
    state["log_offsets"] = offsets
    return events


def _kill_process(target):
    try:
        if re.fullmatch(r"\d{1,7}", target):
            pids = [int(target)]
        else:
            p = subprocess.run(["pgrep", "-x", target], capture_output=True, text=True, timeout=10)
            pids = [int(x) for x in (p.stdout or "").split() if x.isdigit()]
        pids = [pid for pid in pids if pid > 1][:8]
        if not pids:
            return {"ok": False, "error": "proses tidak ditemukan"}
        killed = []
        for pid in pids:
            os.kill(pid, signal.SIGKILL)
            killed.append(pid)
        return {"ok": True, "pids": killed}
    except Exception as e:
        return {"ok": False, "error": str(e)[:300]}


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _quarantine_file(target):
    path = os.path.realpath(target)
    if path.startswith(_PROTECTED):
        return {"ok": False, "error": "path sistem dilindungi"}
    if not os.path.isfile(path):
        return {"ok": False, "error": "file tidak ditemukan"}
    try:
        size = os.path.getsize(path)
        if size > 256 * 1024 * 1024:
            return {"ok": False, "error": "file terlalu besar untuk karantina"}
        digest = _sha256_file(path)
        os.makedirs(QUARANTINE_DIR, mode=0o700, exist_ok=True)
        dest = os.path.join(QUARANTINE_DIR, digest + "_" + os.path.basename(path)[:80])
        shutil.move(path, dest)
        os.chmod(dest, 0o000)
        return {"ok": True, "quarantined": dest, "sha256": digest, "size": size}
    except Exception as e:
        return {"ok": False, "error": str(e)[:300]}


def _zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def _collect_artifacts(scope):
    """Kumpulkan artefak host menjadi satu ZIP + hash, upload base64."""
    entries = []
    paths = ["/etc/passwd", "/etc/group", "/etc/hosts", "/etc/crontab",
             "/etc/ssh/sshd_config", "/var/log/auth.log", "/var/log/syslog",
             "/var/log/secure", "/proc/net/tcp", "/proc/net/udp",
             "/proc/modules", "/proc/self/mountinfo", "/proc/self/environ",
             "/var/lib/dpkg/status", "/etc/os-release"]
    for path in paths:
        try:
            st = os.stat(path)
            if st.st_size > 512 * 1024:
                continue
            with open(path, "rb") as f:
                entries.append(("system" + path.replace("/", "_"), f.read(512 * 1024)))
        except OSError:
            continue
    try:
        ps = subprocess.run(["ps", "aux"], capture_output=True, text=True, timeout=10)
        entries.append(("processes/ps_aux.txt", (ps.stdout or "")[:262144].encode()))
    except Exception:
        pass
    if os.name == "nt":
        win = [("C:\\Windows\\System32\\config\\SYSTEM", "registry/SYSTEM"),
               ("C:\\Windows\\System32\\config\\SOFTWARE", "registry/SOFTWARE"),
               ("C:\\Windows\\Prefetch", "prefetch"),
               ("C:\\$MFT", "mft/$MFT")]
        for src, arc in win:
            try:
                if os.path.isdir(src):
                    for name in os.listdir(src)[:200]:
                        fp = os.path.join(src, name)
                        if os.path.isfile(fp) and os.path.getsize(fp) <= 1024 * 1024:
                            with open(fp, "rb") as f:
                                entries.append((arc + "/" + name, f.read(1024 * 1024)))
                elif os.path.isfile(src) and os.path.getsize(src) <= 4 * 1024 * 1024:
                    with open(src, "rb") as f:
                        entries.append((arc, f.read(4 * 1024 * 1024)))
            except OSError:
                continue
    raw = _zip_bytes(entries)
    if len(raw) > 8 * 1024 * 1024:
        return {"ok": False, "error": "artefak >8MB; persempit scope"}
    digest = hashlib.sha256(raw).hexdigest()
    status, _ = _req("/api/edr/artifacts", {
        "host_id": _host_id(), "name": "collect-" + (scope or "system")[:40] + ".zip",
        "content_b64": base64.b64encode(raw).decode("ascii")})
    return {"ok": status == 200, "sections": len(entries), "bytes": len(raw),
            "sha256": digest, "upload_status": status}


def _memory_dump(scope):
    """Dump memori best-effort: /proc/kcore (cap 8MB) atau metadata proses."""
    method = ""
    raw = b""
    try:
        if os.path.exists("/proc/kcore"):
            with open("/proc/kcore", "rb") as f:
                raw = f.read(8 * 1024 * 1024)
            method = "proc_kcore"
    except OSError:
        raw = b""
    if not raw:
        parts = []
        for path in ("/proc/self/maps", "/proc/self/smaps_rollup", "/proc/self/status"):
            try:
                with open(path, "r", errors="replace") as f:
                    parts.append("### %s\n%s" % (path, f.read(262144)))
            except OSError:
                continue
        raw = "\n".join(parts).encode("utf-8", "replace")
        method = "proc_metadata"
    if not raw:
        return {"ok": False, "error": "tidak ada sumber memori yang bisa dibaca"}
    digest = hashlib.sha256(raw).hexdigest()
    status, _ = _req("/api/edr/artifacts", {
        "host_id": _host_id(), "name": "memory-%s.bin" % int(time.time()),
        "content_b64": base64.b64encode(raw).decode("ascii")})
    return {"ok": status == 200, "bytes": len(raw), "sha256": digest,
            "method": method, "scope": (scope or "self")[:80],
            "upload_status": status}


def _exec_action(action):
    if not ENABLE_RESPONSE:
        return {"ok": False, "error": "active response disabled pada build ini"}
    kind = str(action.get("kind") or "")
    target = str(action.get("target") or "")
    if kind in ("collect_artifacts", "memory_dump"):
        return _collect_artifacts(target) if kind == "collect_artifacts" else _memory_dump(target)
    if os.name != "posix":
        return {"ok": False, "error": "aksi destruktif hanya didukung di POSIX"}
    if kind == "kill_process":
        return _kill_process(target)
    if kind == "quarantine_file":
        return _quarantine_file(target)
    if kind == "block_ip":
        cmd = ["iptables", "-I", "INPUT", "-s", target, "-j", "DROP"]
    elif kind == "unblock_ip":
        cmd = ["iptables", "-D", "INPUT", "-s", target, "-j", "DROP"]
    elif kind == "disable_user":
        cmd = ["usermod", "-L", target]
    elif kind == "enable_user":
        cmd = ["usermod", "-U", target]
    else:
        return {"ok": False, "error": "aksi tidak dikenal"}
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return {"ok": p.returncode == 0, "rc": p.returncode,
                "stdout": (p.stdout or "")[-500:], "stderr": (p.stderr or "")[-500:]}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def _state_path():
    for base in (os.path.expanduser("~"), "/tmp"):
        path = os.path.join(base, ".garuda_edr_state_%s.json" % _host_id()[:12])
        try:
            with open(path, "a", encoding="utf-8"):
                pass
            return path
        except OSError:
            continue
    return os.path.join("/tmp", "garuda_edr_state.json")


def _load_state():
    try:
        with open(_state_path(), "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


def _save_state(state):
    """Replaced in one step: a crash or a full disk keeps the previous state."""
    path = _state_path()
    try:
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(path + ".tmp", path)
    except OSError:
        pass


# Events wait here (in the state file) until the panel has confirmed them.
_BATCH_EVENTS = 500
_QUEUE_EVENTS = 20000   # oldest go first; the panel is told how many
_SENDS_PER_CYCLE = 10   # the panel accepts 60 requests a minute per host
_BATCH_ERRORS = 5       # give up on a batch the panel keeps failing on


def _batch_size(batch):
    return len(batch.get("fim") or []) + len(batch.get("events") or [])


def _drop_batch(state, index=0):
    state["dropped"] = int(state.get("dropped") or 0) + _batch_size(state["queue"].pop(index))


def _enqueue(state, fim, log_events):
    queue = state.setdefault("queue", [])
    if fim or log_events:
        last = queue[-1] if queue else None
        # A batch that was sent once may have arrived: its content must not change.
        if not last or last.get("tried") or \
                _batch_size(last) + len(fim) + len(log_events) > _BATCH_EVENTS:
            last = {"id": os.urandom(12).hex(), "fim": [], "events": []}
            queue.append(last)
        last["fim"].extend(fim)
        last["events"].extend(log_events)
    total = sum(_batch_size(b) for b in queue)
    while total > _QUEUE_EVENTS and len(queue) > 1:
        total -= _batch_size(queue[0])
        _drop_batch(state)


def _send(state, info, rootkit):
    """Send the queue, oldest first. An empty queue still sends one heartbeat."""
    queue = state["queue"]
    actions, outcome = [], "ok"
    for n in range(_SENDS_PER_CYCLE):
        if n and not queue:
            break
        payload = {"info": info, "rootkit": rootkit if n == 0 else [],
                   "dropped": int(state.get("dropped") or 0)}
        batch = queue[0] if queue else None
        if batch:
            batch["tried"] = True
            payload.update(
                batch_id=batch["id"], fim=batch["fim"], events=batch["events"],
                files=[{"path": e["path"], "sha256": e["new_sha256"], "size": e["size"]}
                       for e in batch["fim"] if e.get("new_sha256")])
            _save_state(state)
        status, resp = _req("/api/edr/telemetry", payload)
        if status != 200:
            outcome = "auth" if status in (401, 403) else "retry"
            if batch and status == 500:
                batch["errors"] = int(batch.get("errors") or 0) + 1
            if batch and (status in (400, 413, 422)
                          or int(batch.get("errors") or 0) >= _BATCH_ERRORS):
                _drop_batch(state)
            break
        state["dropped"] = 0
        if batch:
            queue.pop(0)
            _save_state(state)
        if "inventory_needed" in resp:
            state["inventory_needed"] = bool(resp["inventory_needed"])
        info.pop("packages", None)  # once is enough
        actions += resp.get("actions") or []
    return outcome, actions


def cycle(state, first):
    info = _info(full=bool(state.get("inventory_needed")))
    current = _walk_fim()
    changes = []
    if not first:
        changes = _fim_changes(state.get("fim") or {}, current, _pkg_manager_active())
        now = time.time()
        for e in changes:
            e["ts"] = now
    state["fim"] = current
    _enqueue(state, changes, _read_logs(state))
    _save_state(state)

    outcome, actions = _send(state, info, _rootkit())
    for action in actions:
        result = _exec_action(action)
        _req("/api/edr/action-result", {"action_id": action.get("id"), "result": result})
    return outcome


def main():
    once = "--once" in sys.argv
    status, _ = _req("/api/edr/register", {"info": _info()})
    if status in (401, 403):
        return 1
    state = _load_state()
    first = not state.get("fim")
    while True:
        outcome = cycle(state, first)
        first = False
        _save_state(state)
        if outcome == "auth":
            return 1
        if once:
            return 0
        time.sleep(INTERVAL + random.uniform(0, max(1, INTERVAL // 4)))


if __name__ == "__main__":
    sys.exit(main())
