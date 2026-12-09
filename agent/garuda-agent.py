#!/usr/bin/env python3
"""GarudaDeploy Agent — dijalankan panel via SSH (stdlib murni, pakai py3).

Usage:
    python3 agent.py patrol
    python3 agent.py quarantine /var/www/html/uploads/xxx
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import time
import pathlib

def _detect_app_dir() -> pathlib.Path:
    """Pilih webroot yang dipantau. Prioritas: env AGENT_APP_DIR > webroot dengan
    isi terbanyak di kandidat umum (CyberPanel /var/www/<situs>, /home/*/public_html,
    /usr/local/lsws, nginx default). Mencegah baseline-0 karena /var/www/html kosong."""
    env = os.environ.get("AGENT_APP_DIR")
    if env:
        return pathlib.Path(env)
    import glob
    cands = []
    for pat in ("/var/www/*", "/home/*/public_html", "/usr/local/lsws/*/html",
                "/var/www/html", "/srv/www/*", "/usr/share/nginx/html"):
        for d in glob.glob(pat):
            p = pathlib.Path(d)
            if p.is_dir() and not p.is_symlink():
                n = sum(len(files) for _, _, files in os.walk(p))
                if n:
                    cands.append((n, p))
    if cands:
        cands.sort(key=lambda x: -x[0])
        return cands[0][1]
    return pathlib.Path("/var/www/html")


APP_DIR = _detect_app_dir()
UPLOADS_DIR = pathlib.Path(os.environ.get("AGENT_UPLOADS_DIR", str(APP_DIR / "uploads")))
QUARANTINE_DIR = pathlib.Path(os.environ.get("AGENT_QUARANTINE_DIR", "/opt/garuda/quarantine"))
BASELINE_PATH = pathlib.Path(os.environ.get("AGENT_BASELINE", "/opt/garuda/baseline.json"))
BAD_EXTS = {".sh", ".elf", ".exe", ".bin", ".so", ".py", ".pl", ".php", ".cgi", ".phtml", ".asp", ".aspx", ".jsp"}
SUS_ATTS = {"ELF-magic", "executable-bit", "dangerous-ext"}


def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def head_hex(p: pathlib.Path, n=16) -> str:
    with p.open("rb") as f:
        return f.read(n).hex()


def is_elf(b: bytes) -> bool:
    return b.startswith(b"\x7fELF")


def walk_files(root: pathlib.Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {"uploads"}]
        for name in filenames:
            yield pathlib.Path(dirpath) / name


def baseline_diff(events: list, summary: dict):
    if not APP_DIR.is_dir():
        events.append({"type": "WARN", "detail": f"app dir hilang: {APP_DIR}"})
        return
    current = {}
    for p in walk_files(APP_DIR):
        try:
            current[str(p)] = sha256_file(p)
        except (PermissionError, OSError):
            current[str(p)] = "unreadable"
    if not BASELINE_PATH.exists():
        BASELINE_PATH.write_text(json.dumps(current, indent=1))
        events.append({"type": "BASELINE_CREATED", "count": len(current)})
        summary["baseline_files"] = len(current)
        return
    try:
        old = json.loads(BASELINE_PATH.read_text())
    except Exception:
        events.append({"type": "BASELINE_CORRUPT", "detail": "baseline direset ulang"})
        BASELINE_PATH.write_text(json.dumps(current, indent=1))
        return
    added, modified, removed = [], [], []
    for path, digest in current.items():
        if path not in old:
            added.append(path)
        elif old[path] != digest:
            modified.append(path)
    for path in old:
        if path not in current:
            removed.append(path)
    for path in added:
        events.append({"type": "ADDED", "path": path})
    for path in modified:
        events.append({"type": "MODIFIED", "path": path, "old": old[path][:16], "new": current[path][:16]})
    for path in removed:
        events.append({"type": "REMOVED", "path": path})
    BASELINE_PATH.write_text(json.dumps(current, indent=1))
    summary["added"] = len(added)
    summary["modified"] = len(modified)
    summary["removed"] = len(removed)


def check_uploads(events: list, summary: dict):
    if not UPLOADS_DIR.is_dir():
        events.append({"type": "WARN", "detail": f"uploads dir hilang: {UPLOADS_DIR}"})
        return
    for p in sorted(UPLOADS_DIR.iterdir()):
        if not p.is_file():
            continue
        flags = []
        try:
            with p.open("rb") as f:
                magic = f.read(16)
        except OSError:
            continue
        if is_elf(magic):
            flags.append("ELF-magic")
        if os.access(p, os.X_OK):
            flags.append("executable-bit")
        if p.suffix.lower() in BAD_EXTS:
            flags.append("dangerous-ext")
        if not flags:
            continue
        try:
            ev = {
                "type": "SUSPICIOUS_UPLOAD", "path": str(p), "size": p.stat().st_size,
                "sha256": sha256_file(p), "head_hex": magic.hex(), "flags": flags,
                "kind": "ELF" if "ELF-magic" in flags else "suspicious-file",
                "note": ("binary ELF + " + ", ".join(fl for fl in flags if fl != "ELF-magic")
                         if "ELF-magic" in flags else ", ".join(flags)),
            }
            events.append(ev)
            summary["suspicious_uploads"] += 1
        except OSError:
            continue


def cmd_patrol():
    events, summary = [], {"baseline_files": 0, "added": 0, "modified": 0,
                           "removed": 0, "suspicious_uploads": 0}
    baseline_diff(events, summary)
    check_uploads(events, summary)
    verdict = ("ACTIVE_THREAT" if summary["suspicious_uploads"]
               else ("DRIFT" if summary["added"] + summary["modified"] + summary["removed"]
                     else "CLEAN"))
    json.dump({"host": os.uname().nodename, "ts": time.time(), "verdict": verdict,
               "summary": summary, "events": events}, sys.stdout)
    sys.stdout.write("\n")


def cmd_quarantine(path: str):
    src = pathlib.Path(path).resolve()
    if not src.is_file():
        json.dump({"ok": False, "error": f"telah hilang/tidak ada: {src}"}, sys.stdout)
        sys.stdout.write("\n")
        return
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    dest = QUARANTINE_DIR / f"{time.strftime('%Y%m%d-%H%M%S')}-{src.name}"
    shutil.move(str(src), str(dest))
    os.chmod(dest, 0o600)
    json.dump({"ok": True, "quarantined_to": str(dest), "sha256": sha256_file(dest)}, sys.stdout)
    sys.stdout.write("\n")


def cmd_remediate(target: str):
    """Bersihkan ancaman TUNTAS: stop+disable systemd service, kill proses, quarantine
    binary + persistence. target = nama proses/service/binary (mis 'xmrig', 'gs-dbus')."""
    res = {"target": target, "actions": [], "quarantined": []}
    name = os.path.basename(target)
    # 1. stop + disable systemd service yang menyebut target (persistence)
    for svc in _sh(f"systemctl list-units --type=service --all 2>/dev/null | grep -i '{name}' "
                   "| awk '{print $1}'").splitlines():
        _sh(f"systemctl stop {svc} 2>/dev/null"); _sh(f"systemctl disable {svc} 2>/dev/null")
        res["actions"].append(f"service {svc} stopped+disabled")
        sf = _sh(f"systemctl cat {svc} 2>/dev/null | grep -i '^# ' | head -1 | tr -d '# '")
        if sf and pathlib.Path(sf).is_file():
            QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
            dst = QUARANTINE_DIR / f"{time.strftime('%Y%m%d-%H%M%S')}-{pathlib.Path(sf).name}"
            shutil.move(sf, str(dst)); res["quarantined"].append(str(dst))
    # 2. kill proses yang mengandung target
    pids = _sh(f"pgrep -f '{name}' 2>/dev/null").splitlines()
    for pid in pids:
        if pid.isdigit():
            _sh(f"kill -9 {pid} 2>/dev/null"); res["actions"].append(f"killed pid {pid}")
    # 3. quarantine binary/script terkait
    for p in {target, f"/root/{name}", f"/tmp/{name}", f"/usr/sbin/{name}", f"/usr/bin/{name}"}:
        pp = pathlib.Path(p)
        if pp.is_file():
            QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
            dst = QUARANTINE_DIR / f"{time.strftime('%Y%m%d-%H%M%S')}-{pp.name}"
            try:
                shutil.move(str(pp), str(dst)); os.chmod(dst, 0o600)
                res["quarantined"].append(str(dst))
            except OSError:
                pass
    res["ok"] = bool(res["actions"] or res["quarantined"])
    json.dump(res, sys.stdout); sys.stdout.write("\n")


# ── RECON: pemetaan menyeluruh (auto-jalan pas enroll) ──────────────────────
import re
import subprocess


def _sh(cmd: str, timeout: int = 15) -> str:
    """Jalankan perintah shell, kembalikan stdout ter-strip. Aman-gagal: '' bila error."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception:
        return ""


def _ver(cmd: str) -> str:
    return _sh(cmd + " 2>/dev/null | head -1")


def recon_webserver() -> dict:
    """Deteksi webserver + versi + webroot yang bener (bukan /var/www/html kosong)."""
    ws = {}
    if _sh("command -v nginx"):
        ws["nginx"] = _ver("nginx -v 2>&1")
    if _sh("command -v apache2") or _sh("command -v httpd"):
        ws["apache"] = _ver("apache2 -v 2>/dev/null || httpd -v")
    if _sh("command -v lsws") or _sh("ls /usr/local/lsws 2>/dev/null"):
        ws["litespeed"] = _ver("/usr/local/lsws/bin/lshttpd -v 2>/dev/null")
    # webroot dengan isi terbanyak (bukan default kosong)
    import glob
    cands = []
    for pat in ("/var/www/*", "/home/*/public_html", "/home/*/*/public_html",
                "/usr/local/lsws/*/html", "/srv/www/*", "/var/www/html"):
        for d in glob.glob(pat):
            p = pathlib.Path(d)
            if p.is_dir() and not p.is_symlink():
                n = sum(len(f) for _, _, f in os.walk(p))
                if n:
                    cands.append((n, str(p)))
    cands.sort(key=lambda x: -x[0])
    return {"servers": ws, "webroots": [c[1] for c in cands[:5]],
            "primary_webroot": cands[0][1] if cands else None}


def recon_stack(webroots: list) -> dict:
    """Deteksi stack aplikasi: PHP/CyberPanel/WordPress, Node/PM2/React, Python, dsb."""
    stack = {}
    if _sh("command -v php"):
        stack["php"] = _ver("php -v")
    if _sh("command -v node"):
        stack["node"] = _ver("node -v")
    if _sh("command -v npm"):
        stack["npm"] = _ver("npm -v")
    if _sh("command -v python3"):
        stack["python3"] = _ver("python3 -V 2>&1")
    # process manager / runtime
    if _sh("command -v pm2"):
        stack["pm2"] = _ver("pm2 -v")
        stack["pm2_apps"] = _sh("pm2 jlist 2>/dev/null | head -c 400")[:400]
    if _sh("command -v docker"):
        stack["docker"] = _ver("docker -v")
    # panel hosting
    if pathlib.Path("/usr/local/CyberCP").exists() or _sh("command -v cyberpanel"):
        stack["cyberpanel"] = _ver("cat /usr/local/CyberCP/version 2>/dev/null || echo installed")
    # per-webroot framework fingerprint
    fw = []
    for wr in (webroots or [])[:3]:
        p = pathlib.Path(wr)
        if (p / "wp-config.php").exists():
            fw.append({"root": wr, "framework": "WordPress",
                       "version": _ver(f"grep -o '\\$wp_version = .[0-9.]*' {wr}/wp-includes/version.php 2>/dev/null")})
        elif (p / "package.json").exists():
            pj = _sh(f"cat {wr}/package.json 2>/dev/null | head -c 300")
            fw.append({"root": wr, "framework": "Node/JS", "package_json": pj[:200]})
        elif (p / "artisan").exists():
            fw.append({"root": wr, "framework": "Laravel"})
        elif (p / "manage.py").exists():
            fw.append({"root": wr, "framework": "Django"})
        elif (p / "composer.json").exists():
            fw.append({"root": wr, "framework": "PHP/Composer"})
    stack["frameworks"] = fw
    return stack


def recon_kernel() -> dict:
    """Kernel + OS + kandidat LPE/0day berdasarkan versi."""
    kr = _sh("uname -r")
    osr = _sh("cat /etc/os-release 2>/dev/null | grep PRETTY_NAME")
    # kandidat CVE kernel umum (heuristik versi — bukan exploit, hanya flag utk analyst)
    cves = []
    def v(ver):
        m = re.findall(r"\d+", ver)[:3]
        return tuple(int(x) for x in m) if m else (0, 0, 0)
    kv = v(kr)
    if kv < (5, 10, 0):
        cves.append("CVE-2022-0847 DirtyPipe (kernel<5.8+)")
    if (5, 8, 0) <= kv < (5, 16, 11):
        cves.append("CVE-2022-2588 / netfilter LPE")
    if kv < (6, 2, 0):
        cves.append("CVE-2023-32233 netfilter nf_tables LPE")
    if (5, 14, 0) <= kv < (6, 6, 0):
        cves.append("CVE-2024-1086 nf_tables uaf (banyak distro)")
    return {"kernel": kr, "os": osr, "candidate_kernel_cves": cves,
            "uptime": _sh("uptime -p 2>/dev/null")}


def recon_security() -> dict:
    """Persistence & permukaan serangan: proses tree, koneksi keluar (C2?), ssh keys,
    cron mencurigakan, listening port, SUID, webshell — ala skill incident-response."""
    return {
        "process_tree": _sh("pstree -ap 2>/dev/null | head -60")[:1500],
        "procs_suspicious": _sh("ps aux 2>/dev/null | grep -iE 'gs-dbus|gs-netcat|gsocket|kworker|kinsing|miner|xmrig|nc -l|ncat|/dev/tcp|bash -i|/tmp/\\.|base64 -d|curl.*\\|.*sh|wget.*\\|.*sh' | grep -v grep | head -20")[:1200],
        "conn_outbound": _sh("ss -antp 2>/dev/null | grep -vE 'LISTEN' | head -40")[:1500],
        "listening": _sh("ss -tlnp 2>/dev/null | head -30")[:1200],
        "authorized_keys": _sh("cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null")[:800],
        "crontab": _sh("cat /etc/crontab /var/spool/cron/* /home/*/.crontab 2>/dev/null | grep -vE '^#|^$' | head -30")[:800],
        "systemd_suspicious": _sh("systemctl list-units --type=service --state=running 2>/dev/null | grep -iE 'gs-|backdoor|miner|\\.service$' | grep -viE 'sshd|cron|nginx|apache|mysql|docker|systemd|networkd|resolved|rsyslog|polkit|dbus|getty|user@|udisks' | head -15")[:800],
        "recent_tmp_exec": _sh("find /tmp /dev/shm /var/tmp -type f -executable 2>/dev/null | head -20")[:600],
        "suid_new": _sh("find / -perm -4000 -type f 2>/dev/null -newermt '30 days ago' | grep -vE '/usr/(bin|sbin|lib)|^/snap' | head -15")[:500],
        "failed_ssh_count": _sh("grep -ihcE 'failed password|invalid user' /var/log/auth.log /var/log/secure 2>/dev/null | paste -sd+ | bc 2>/dev/null || echo 0"),
    }


def recon_webshells(webroots: list) -> dict:
    """Deteksi PHP webshell (WSO/c99/r57/b374k) & file mencurigakan di webroot."""
    hits = []
    for wr in (webroots or [])[:4]:
        # pola webshell umum + eval/base64 + upload exec
        out = _sh(
            f"grep -rilE 'eval\\s*\\(\\s*(base64_decode|gzinflate|str_rot13)|"
            f"WSO|c99shell|r57|b374k|FilesMan|passthru\\s*\\(|shell_exec\\s*\\(|"
            f"\\$_(GET|POST|REQUEST)\\[.{1,20}\\]\\s*\\(' "
            f"'{wr}' --include='*.php' --include='*.phtml' 2>/dev/null | head -20")
        for line in out.splitlines():
            hits.append({"root": wr, "file": line})
    return {"webshell_candidates": hits[:25], "count": len(hits)}


def recon_domains() -> dict:
    """Petakan domain → document root (vhost nginx/apache/litespeed/CyberPanel)."""
    doms = []
    # nginx vhost
    for f in _sh("grep -rl 'server_name' /etc/nginx 2>/dev/null | head -10").splitlines():
        names = _sh(f"grep -oE 'server_name\\s+[^;]+' '{f}' 2>/dev/null | head -3")
        root = _sh(f"grep -oE 'root\\s+[^;]+' '{f}' 2>/dev/null | head -1")
        if names:
            doms.append({"conf": f, "domains": names.replace("server_name", "").strip(),
                         "root": root.replace("root", "").strip()})
    # CyberPanel / OpenLiteSpeed vhosts
    for f in _sh("ls /usr/local/lsws/conf/vhosts/*/vhconf.conf 2>/dev/null | head -10").splitlines():
        dom = f.split("/")[-2]
        root = _sh(f"grep -oE 'vh_root\\s+[^\\n]+' '{f}' 2>/dev/null | head -1") or \
               _sh(f"grep -oE 'docRoot\\s+[^\\n]+' '{f}' 2>/dev/null | head -1")
        doms.append({"conf": f, "domains": dom, "root": root.split()[-1] if root else ""})
    # SSL certs (domain aktif)
    certs = _sh("ls /etc/letsencrypt/live/ /root/.acme.sh/*/ 2>/dev/null | grep -vE 'README|:' | head -20")
    return {"vhosts": doms[:20], "ssl_domains": certs.split()[:20]}


def recon_logs() -> dict:
    """Analisis log: bruteforce SSH, dir-bruteforce web, error mencurigakan."""
    return {
        "ssh_bruteforce": _sh("grep -ihE 'failed password|invalid user' /var/log/auth.log /var/log/secure 2>/dev/null | grep -oE 'from [0-9.]+' | sort | uniq -c | sort -rn | head -10")[:600],
        "web_404_scan": _sh("grep -hoE 'GET [^ ]+ HTTP/1\\.[01]\" 404' /var/log/nginx/*access*.log /var/log/apache2/*access*.log /usr/local/lsws/logs/*access* 2>/dev/null | awk '{print $2}' | sort | uniq -c | sort -rn | head -15")[:600],
        "web_scan_ua": _sh("grep -ihE 'sqlmap|nikto|nmap|masscan|gobuster|dirbuster|nuclei|acunetix|wpscan' /var/log/nginx/*access*.log /var/log/apache2/*access*.log /usr/local/lsws/logs/*access* 2>/dev/null | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -10")[:500],
        "recent_logins": _sh("last -i -n 15 2>/dev/null | head -15")[:500],
    }


def cmd_recon():
    """Recon menyeluruh — dipanggil panel pas enroll. Kembalikan JSON terstruktur
    yang di-index dashboard (asset, stack, kernel, webshell, domain, log, kandidat CVE)."""
    ws = recon_webserver()
    webroots = ws.get("webroots")
    out = {
        "host": os.uname().nodename, "ts": time.time(),
        "webserver": ws, "stack": recon_stack(webroots),
        "kernel": recon_kernel(), "security": recon_security(),
        "webshells": recon_webshells(webroots),
        "domains": recon_domains(), "logs": recon_logs(),
    }
    # ringkas kandidat CVE dari stack (untuk analyst)
    hints = list(out["kernel"].get("candidate_kernel_cves", []))
    if out["stack"].get("cyberpanel"):
        hints.append("CyberPanel: cek CVE-2024-51378/51567/51568 (pre-auth RCE)")
    if out["stack"].get("php"):
        hints.append("PHP terdeteksi — cek versi vs CVE terbaru")
    if out["webshells"].get("count"):
        hints.append(f"⚠ {out['webshells']['count']} webshell kandidat — kemungkinan SUDAH dikompromi")
    out["cve_hints"] = hints
    json.dump(out, sys.stdout)
    sys.stdout.write("\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["patrol", "quarantine", "recon", "remediate"])
    ap.add_argument("path", nargs="?", default=None)
    args = ap.parse_args()
    if args.cmd == "patrol":
        cmd_patrol()
    elif args.cmd == "recon":
        cmd_recon()
    elif args.cmd == "remediate":
        cmd_remediate(args.path)
    else:
        cmd_quarantine(args.path)


if __name__ == "__main__":
    main()
