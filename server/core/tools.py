"""Tool Registry — kapabilitas nyata untuk agent CAKRA SIAGA (bukan chatbot).

Setiap tool:
  - SCOPE-LOCKED: akses target divalidasi scope.enforce(); di luar ROE → ScopeViolation.
  - TER-AUDIT: setiap pemanggilan dicatat append-only via events.audit (TOOL_CALL).
  - AMAN-by-default: exec memakai whitelist perintah; SSH fleet memakai kredensial
    terkelola (keyless ed25519 + known-host verify) — agent tak pernah melihat secret.

Ini yang membedakan "agent yang menjawab" vs "agent yang bekerja": LLM memutuskan,
tool yang bertindak — di dalam gerbang ROE dan di bawah kendali manusia (HITL).
"""
from __future__ import annotations

import json
import re
import shlex
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import events, fleet, scope


class ToolError(Exception):
    """Kesalahan tool yang aman ditampilkan ke agent (tanpa traceback bocor)."""


@dataclass
class Tool:
    name: str
    description: str
    # skema argumen sederhana: {nama: {"type":..., "desc":..., "required":bool}}
    args: dict[str, dict] = field(default_factory=dict)
    fn: Callable[..., Any] = field(repr=False, default=None)

    def schema(self) -> dict:
        return {"name": self.name, "description": self.description, "args": self.args}


# MODE PERINTAH AGENT — dipilih operator via env.
#
#   AGENT_UNRESTRICTED=0 (DEFAULT AMAN): agent dibatasi whitelist perintah defensif —
#     fail-safe. LLM/prompt-injection tak bisa menjalankan perintah arbitrary di node.
#     Cocok untuk demo, operator junior, dan deployment yang menghargai keselamatan.
#
#   AGENT_UNRESTRICTED=1 (BREAK-GLASS, opt-in eksplisit): agent bebas menjalankan
#     perintah apapun — hanya bila operator paham risikonya. Tetap dijaga scope-lock
#     ROE (host mana yang boleh) + audit penuh, tapi filter perintah dimatikan.
import os
UNRESTRICTED = os.environ.get("AGENT_UNRESTRICTED", "0") in ("1", "true", "yes")

_EXEC_WHITELIST = (
    "whoami", "hostname", "uname", "uptime", "id", "pwd", "date",
    "ps", "ss", "netstat", "ip", "df", "du", "free", "ls", "find",
    "cat", "head", "tail", "grep", "awk", "sed", "wc", "sort", "uniq",
    "systemctl status", "systemctl list", "journalctl",
    "last", "lastlog", "w", "lsof", "stat", "sha256sum", "md5sum", "file",
    "crontab -l", "iptables -L", "sshd -T", "nginx -t", "apachectl -t",
)
_EXEC_DENY_CMDS = {"rm", "rmdir", "mkfs", "dd", "shutdown", "reboot", "poweroff",
                   "useradd", "userdel", "usermod", "passwd", "chpasswd", "chown",
                   "chgrp", "mount", "umount", "curl", "wget", "nc", "ncat", "netcat",
                   "socat", "telnet", "bash", "sh", "zsh", "dash", "eval", "exec",
                   "kill", "killall", "pkill", "iptables", "apt", "apt-get",
                   "yum", "dnf", "pip", "pip3", "npm", "docker", "kubectl"}
_EXEC_DENY_PATTERNS = ("> /", ">> /", ":(){", "tee /", "chmod 777", "chmod -r")


def _check_cmd(cmd: str) -> None:
    """Validasi perintah agent. Mode tak-terbatas: loloskan semua (operator bertanggung
    jawab); mode dibatasi: terapkan whitelist + deny sebagai rem darurat."""
    c = cmd.strip()
    if not c:
        raise ToolError("perintah kosong")
    if UNRESTRICTED:
        return  # OPSI C — kebebasan penuh; scope-lock ROE & audit tetap menjaga di lapisan lain
    low = c.lower()
    for pat in _EXEC_DENY_PATTERNS:
        if pat in low:
            raise ToolError(f"ditolak kebijakan: pola terlarang {pat!r}")
    if "systemctl" in low and not any(x in low for x in ("status", "list-units", "list-unit-files", "is-active", "is-enabled", "show")):
        raise ToolError("ditolak kebijakan: systemctl hanya boleh read-only (status/list/show)")
    import re
    for seg in re.split(r"[|;&\n]|`|\$\(", low):
        seg = seg.strip()
        if not seg:
            continue
        cmd0 = seg.split()[0].lstrip("({")
        base = cmd0.rsplit("/", 1)[-1]
        if base in _EXEC_DENY_CMDS:
            raise ToolError(f"ditolak kebijakan: perintah terlarang '{base}'")
        if not any(seg == p or seg.startswith(p + " ") for p in _EXEC_WHITELIST):
            raise ToolError(
                f"ditolak kebijakan: '{base}' bukan perintah defensif yang diizinkan. "
                "Set AGENT_UNRESTRICTED=1 untuk mode bebas.")


def _ok(data: Any) -> dict:
    return {"ok": True, "data": data}


# ── Implementasi tool ──────────────────────────────────────────────────────

def t_fleet_list() -> dict:
    sv = events.rows("servers", order="id ASC", limit=100)
    return _ok([{"id": s["id"], "name": s["name"], "host": s["host"],
                 "port": s["ssh_port"], "user": s["user"], "status": s.get("status", "?")}
                for s in sv])


def t_ssh_exec(server_id: int, command: str) -> dict:
    _check_cmd(command)
    sv = fleet._server(server_id)  # raises bila id tak ada
    scope.enforce(sv["host"], actor="agent")  # gerbang ROE — di luar → ScopeViolation
    code, out, err = fleet._exec(sv, command, timeout=25)
    return _ok({"server": sv["name"], "host": sv["host"], "exit": code,
                "stdout": out[-4000:], "stderr": err[-1500:]})


def t_patrol(server_id: int) -> dict:
    sv = fleet._server(server_id)
    scope.enforce(sv["host"], actor="agent")
    return _ok(fleet.patrol(server_id))


def t_intel_lookup(indicator: str) -> dict:
    from . import intel  # import lokal: hindari circular
    return _ok(intel.lookup(indicator))


def t_leakix_search(query: str, scope: str = "leak", limit: int = 10) -> dict:
    from . import intel
    return intel.leakix_search(query, scope=scope, limit=min(int(limit or 10), 25))


def t_state() -> dict:
    return _ok({
        "findings": events.rows("findings", order="id DESC", limit=50),
        "alerts": events.rows("alerts", order="id DESC", limit=30),
        "actions": events.rows("actions", order="id DESC", limit=30),
        "assets": events.rows("assets", order="id ASC", limit=25),
    })


def t_alerts(limit: int = 20) -> dict:
    return _ok(events.rows("alerts", order="id DESC", limit=min(int(limit or 20), 100)))


def t_read_file(path: str) -> dict:
    # baca file lokal panel yang aman: batasi ke artefak/laporan, bukan secret
    import os
    from pathlib import Path
    base = Path(os.environ.get("REPORTS_DIR", "/app/reports")).resolve()
    target = (base / path).resolve() if not os.path.isabs(path) else Path(path).resolve()
    if base not in target.parents and target != base:
        raise ToolError(f"baca file dibatasi ke {base} (laporan/artefak), bukan {target}")
    if not target.exists():
        raise ToolError(f"file tak ada: {target}")
    return _ok({"path": str(target), "content": target.read_text(errors="replace")[:6000]})


def t_propose_block(ip: str, reason: str, ttl: int = 600) -> dict:
    """Usulkan blokir IP → masuk antrean HITL (manusia yang approve). Aman-by-design."""
    scope.enforce(ip, actor="agent")  # hanya target dalam ROE yang bisa di-usulkan
    aid = events.insert("actions", ts=time.time(), kind="AUTO-BLOCK-IP", target=ip,
                        mode="HITL", status="proposed", ttl_expires=time.time() + ttl,
                        detail=f"[agent] {reason}")
    return _ok({"action_id": aid, "status": "proposed",
                "note": "menunggu persetujuan operator (HITL)"})


# ── Tools 0-Day Radar (agent bisa self-crawl semua sumber CVE) ───────────────

def t_radar_cve(query: str) -> dict:
    from . import radar_v2  # import lokal: hindari circular + muat cache saat dipakai
    return _ok(radar_v2.cve_detail(query))


def t_radar_search(keyword: str) -> dict:
    from . import radar_v2
    return _ok(radar_v2.keyword_search(keyword, per_page=10))


def t_radar_vendor(vendor: str) -> dict:
    from . import radar_v2
    return _ok(radar_v2.vit_vendor_cves(vendor, limit=15))


def t_radar_feed(days: int = 14, category: str = "", vendor: str = "") -> dict:
    from . import radar_v2
    return _ok(radar_v2.feed(days=days, category=category, vendor=vendor, limit=15))


def t_fleet_recon(server_id: int) -> dict:
    """Recon menyeluruh node fleet: webserver/webroot/stack/kernel/webshell/domain/
    log/koneksi — hasil ter-index sebagai asset. Peka anomali."""
    sv = fleet._server(server_id)
    scope.enforce(sv["host"], actor="agent")
    return _ok(fleet.recon(server_id))


def t_fleet_quarantine(server_id: int, path: str) -> dict:
    """Karantina file berbahaya (webshell/backdoor) di node fleet — pindahkan ke
    agent quarantine dir (AGENT_QUARANTINE_DIR). Tindakan nyata, tercatat audit."""
    sv = fleet._server(server_id)
    scope.enforce(sv["host"], actor="agent")
    return _ok(fleet.quarantine(server_id, path))


def _valid_uuid(s: str) -> bool:
    import uuid as _u
    try:
        _u.UUID(str(s))
        return True
    except (ValueError, AttributeError, TypeError):
        return False


def t_sandbox_submit(filename: str, content_b64: str) -> dict:
    """Submit sampel (base64) ke Malware Analysis Sandbox untuk analisis statis terisolasi.
    Sampel TIDAK dieksekusi. Pakai untuk bongkar binary/script mencurigakan yang ditemukan
    di fleet (mis. hasil fleet_recon webshell) — ketahui isi, behavior, dan koneksi C2-nya."""
    import base64
    import binascii
    from . import sandbox_service
    if not content_b64 or len(content_b64) > 48 * 1024 * 1024:
        return _ok({"ok": False, "error": "content_b64 kosong / melebihi batas"})
    try:
        data = base64.b64decode(content_b64, validate=True)
    except (binascii.Error, ValueError):
        return _ok({"ok": False, "error": "content_b64 bukan base64 valid (strict)"})
    if not data:
        return _ok({"ok": False, "error": "sampel kosong setelah decode"})
    return _ok(sandbox_service.submit_sample(data, filename, source="agent", submitted_by=actor_or_agent()))


def t_sandbox_analyze(job_id: str) -> dict:
    """Jalankan analisis statis terisolasi untuk job sandbox (job_id dari sandbox_submit).
    Hasil: Go/ELF/PE parse, network IOC (IP/domain/C2), behavioral inference, reverse
    engineering, VirusTotal cross-check. BUKTI, bukan gimmick."""
    from . import sandbox_service
    if not _valid_uuid(job_id):
        return _ok({"ok": False, "error": "job_id harus UUID valid"})
    return _ok(sandbox_service.run_analysis(job_id))


def t_sandbox_result(job_id: str) -> dict:
    """Ambil hasil analisis sandbox (indicators, network IOC, behavior, VT, custody)."""
    from . import sandbox_service
    if not _valid_uuid(job_id):
        return _ok({"ok": False, "error": "job_id harus UUID valid"})
    return _ok(sandbox_service.get_result(job_id))


def actor_or_agent() -> str:
    return "agent"


def t_fleet_remediate(server_id: int, target: str) -> dict:
    """Bersihkan ancaman TUNTAS di node: stop+disable service persistence, kill proses,
    quarantine binary. target = nama proses/service (mis 'xmrig', 'gs-dbus')."""
    sv = fleet._server(server_id)
    scope.enforce(sv["host"], actor="agent")
    rc, out, err = fleet._exec(
        sv, fleet._agent_cmd(sv, f"remediate {shlex.quote(target)}") + " 2>&1",
        timeout=fleet.PATROL_TIMEOUT + 20)
    import json as _j
    try:
        data = _j.loads(out.strip().splitlines()[-1])
    except Exception:
        data = {"ok": False, "raw": (out + err)[:300]}
    events.audit("agent", "FLEET_REMEDIATE", f"{sv['name']}:{target} -> {data.get('ok')}")
    return _ok(data)


# Kata-kunci produk/CVE umum → perintah SSH ringan untuk VALIDASI versi/patch di node.
# Tujuannya: bukti nyata "terdampak/tidak" (bukan tebakan) — cek binary, versi, file rentan.
_VULN_PROBES: dict[str, str] = {
    "node": "command -v node && node --version || echo 'no node'",
    "npm": "command -v npm && npm --version || echo 'no npm'",
    "pm2": "command -v pm2 && pm2 --version || echo 'no pm2'",
    "nginx": "command -v nginx && nginx -v 2>&1 || echo 'no nginx'",
    "apache": "command -v apache2 apache2ctl httpd 2>/dev/null && apache2 -v 2>/dev/null || httpd -v 2>/dev/null || echo 'no apache'",
    "php": "command -v php && php --version | head -1 || echo 'no php'",
    "python": "command -v python3 && python3 --version || echo 'no python3'",
    "openssh": "command -v sshd && sshd -V 2>&1 | head -1 || ssh -V 2>&1 || echo 'no sshd'",
    "sudo": "command -v sudo && sudo --version | head -1 || echo 'no sudo'",
    "openssl": "command -v openssl && openssl version || echo 'no openssl'",
    "curl": "command -v curl && curl --version | head -1 || echo 'no curl'",
    "git": "command -v git && git --version || echo 'no git'",
    "docker": "command -v docker && docker --version || echo 'no docker'",
    "kernel": "uname -r",
    "linux": "uname -r",
}


def _probe_cmd_for(keyword: str, cve: str) -> str:
    """Susun perintah validasi SSH dari keyword/CVE — match ke probe versi yang relevan."""
    kw = (keyword or "").lower()
    cve_l = (cve or "").lower()
    # CVE ID tak mengandung nama produk ("cve-2024-6387" tak bilang 'openssh') — petakan
    # CVE → produk via NVD. Pakai EXACT product-match ke _VULN_PROBES agar tak salah-match
    # substring (mis 'node' kena 'compute_node' padahal CVE-nya openssh).
    probe_keys = set(_VULN_PROBES.keys())
    if not any(k in kw for k in probe_keys) and cve:
        try:
            from . import radar_v2
            det = radar_v2.cve_detail(cve).get("result", {}) or {}
            prods = {str(v).lower() for v in det.get("vendors", []) + det.get("products", [])}
            exact = sorted(p for p in prods if p in probe_keys)  # exact product yang kita punya probe-nya
            kw = " ".join([kw] + exact)
        except Exception:
            pass
    parts = []
    for key, cmd in _VULN_PROBES.items():
        # word-boundary match agar 'node' tak kena 'compute_node'
        if re.search(rf"(?<![a-z0-9_]){re.escape(key)}(?![a-z0-9_])", kw) or key in cve_l:
            parts.append(cmd)
    if not parts:
        # fallback: grep kernel + cek file yang sering jadi target 0-day umum
        parts = ["uname -r", "command -v curl node nginx php sshd sudo 2>/dev/null"]
    return " ; echo '---' ; ".join(parts[:4])


def _parse_ver(v: str) -> tuple:
    """Ubah string versi jadi tuple angka/string untuk perbandingan (best-effort)."""
    import re as _re
    parts = _re.findall(r"\d+|[a-z]+", (v or "").lower())
    return tuple(int(p) if p.isdigit() else p for p in parts)


def _ver_in_range(installed: str, rng: dict) -> str:
    """Bandingkan versi terinstall dengan rentang rentan CVE.
    Return 'VULNERABLE' / 'NOT_VULNERABLE' / 'UNKNOWN'."""
    if not installed:
        return "UNKNOWN"
    inst = _parse_ver(installed)
    try:
        if rng.get("exact"):
            return "VULNERABLE" if installed.strip() == str(rng["exact"]) else "NOT_VULNERABLE"
        lo = rng.get("from")
        hi_excl = rng.get("to_excl")
        hi_incl = rng.get("to_incl")
        if lo and inst < _parse_ver(str(lo)):
            return "NOT_VULNERABLE"  # di bawah rentang mulai
        if hi_excl and inst >= _parse_ver(str(hi_excl)):
            return "NOT_VULNERABLE"  # sudah di versi ter-patch
        if hi_incl and inst > _parse_ver(str(hi_incl)):
            return "NOT_VULNERABLE"
        if lo or hi_excl or hi_incl:
            return "VULNERABLE"  # masuk rentang
    except Exception:
        return "UNKNOWN"
    return "UNKNOWN"


def _extract_ver_from_evidence(evidence: str, keyword: str) -> str:
    """Tarik nomor versi dari output SSH probe (mis 'OpenSSH_9.6p1' → '9.6p1')."""
    import re as _re
    kw = (keyword or "").lower()
    pats = {
        "openssh": r"OpenSSH[_ ]([0-9][0-9a-zp.\-]*)", "ssh": r"OpenSSH[_ ]([0-9][0-9a-zp.\-]*)",
        "nginx": r"nginx/([0-9.]+)", "node": r"v?([0-9]+\.[0-9]+\.[0-9]+)",
        "php": r"PHP ([0-9.]+)", "sudo": r"Sudo version ([0-9.]+[0-9a-zp]*)",
        "openssl": r"OpenSSL ([0-9.]+[a-z]?)", "curl": r"curl ([0-9.]+)",
        "apache": r"Apache/([0-9.]+)", "python": r"Python ([0-9.]+)",
    }
    for key, pat in pats.items():
        if key in kw:
            m = _re.search(pat, evidence or "", _re.I)
            if m:
                return m.group(1)
            return ""  # keyword spesifik tapi versi tak ketemu → UNKNOWN, jangan fallback ke versi lain
    # fallback: hanya bila keyword UMUM (tak ada pola spesifik) — ambil versi pertama
    if any(k in kw for k in pats):
        return ""  # ada keyword spesifik tapi tak match pola → jujur UNKNOWN
    m = _re.search(r"\b(\d+\.\d+(?:\.\d+)?[a-z0-9p]*)\b", evidence or "")
    return m.group(1) if m else ""


def t_fleet_affected(cve: str = "", vendor: str = "", product: str = "",
                     keyword: str = "", validate: bool = True) -> dict:
    """PETAKAN CVE/kerentanan ke server fleet yang TERDAMPAK berdasar data recon
    (stack/kernel/webroot per node), lalu opsional VALIDASI via SSH — cek versi/file
    rentan beneran ada di node. Bukan tebakan: bukti nyata terdampak/tidak per server.
    Pakai untuk jawab 'server mana yang kena CVE-X' atau 'LPE terbaru ngaruh ke mana'."""
    kw = (keyword or product or vendor or cve or "").lower()
    tokens = [t for t in re.split(r"[^a-z0-9]+", kw) if len(t) >= 3]
    servers = events.rows("servers", order="id ASC", limit=100)
    affected, clean, unknown = [], [], []
    for s in servers:
        # note = ringkasan recon (JSON valid) — stack_keys, webroot, kernel, dll
        try:
            note = json.loads(s.get("note") or "{}")
        except Exception:
            note = {}
        hay = " ".join([str(note.get("primary_webroot") or ""),
                        " ".join(note.get("stack_keys") or []),
                        str(note.get("kernel") or ""),
                        str(s.get("name", "")), str(s.get("host", ""))]).lower()
        hit = [t for t in tokens if t in hay]
        rec = {"id": s["id"], "name": s["name"], "host": s["host"],
               "matched": hit, "webroot": note.get("primary_webroot"),
               "stack": note.get("stack_keys", [])}
        if hit:
            affected.append(rec)
        elif not note or not note.get("stack_keys"):  # recon kosong/gagal → TIDAK diketahui,
            unknown.append(rec)                       # BUKAN 'clean' (jangan salah-aman)
        else:
            clean.append(rec)
    result = {"cve": cve, "keyword": kw, "total_servers": len(servers),
              "affected": affected, "clean": [c["name"] for c in clean],
              "unknown": [u["name"] for u in unknown]}
    # VALIDASI via SSH pada node yang match — TARIK versi terinstall, lalu BANDINGKAN
    # dengan rentang versi rentan CVE (affected_versions dari NVD) → verdict VULNERABLE /
    # NOT_VULNERABLE dengan bukti. Bukan tebakan keyword.
    if validate and (affected or unknown):
        # ambil rentang versi rentan dari CVE (bila cve diisi)
        vuln_ranges = []
        if cve:
            try:
                from . import radar_v2
                vuln_ranges = (radar_v2.cve_detail(cve).get("result", {}) or {}).get("affected_versions", [])
            except Exception:
                vuln_ranges = []
        cmd = _probe_cmd_for(kw, cve)
        probes = []
        # probe node affected DAN unknown (belum recon) — tutup celah salah-aman: server
        # tanpa inventaris tetap divalidasi SSH langsung, bukan otomatis dianggap bersih.
        for a in (affected + unknown)[:6]:  # batasi 6 node agar cepat
            try:
                sv = fleet._server(a["id"])
                scope.enforce(sv["host"], actor="agent")
                rc, out, err = fleet._exec(sv, cmd, timeout=25)
                evidence = (out or err or "")[-600:]
                installed = _extract_ver_from_evidence(evidence, kw)
                # bandingkan dengan tiap rentang yang produknya relevan
                verdict = "UNKNOWN"
                if installed and vuln_ranges:
                    verdicts = {(_ver_in_range(installed, r)) for r in vuln_ranges}
                    if "VULNERABLE" in verdicts:
                        verdict = "VULNERABLE"
                    elif verdicts == {"NOT_VULNERABLE"}:
                        verdict = "NOT_VULNERABLE"
                probes.append({"server": sv["name"], "installed_version": installed or "?",
                               "verdict": verdict, "evidence": evidence[-300:],
                               "checked_ranges": len(vuln_ranges)})
            except Exception as e:
                probes.append({"server": a["name"], "error": f"{type(e).__name__}: {e}"})
        result["validation"] = probes
    events.audit("agent", "FLEET_AFFECTED",
                 f"{cve or kw}: affected={len(affected)} validate={validate}")
    return _ok(result)


def t_dlp_endpoint_events(limit: int = 30, host: str = "", user: str = "",
                          policy: str = "", severity: str = "") -> dict:
    from . import siem
    rows = siem.search_events(type_="dlp_endpoint",
                              limit=max(1, min(int(limit or 30), 200)))
    out = []
    for ev in rows:
        try:
            sig = json.loads(ev.get("signals_json") or "{}")
        except ValueError:
            sig = {}
        if host and host.lower() not in str(ev.get("host") or "").lower():
            continue
        if user and user.lower() not in str(ev.get("user") or "").lower():
            continue
        if policy and policy.lower() not in str(sig.get("policy") or "").lower():
            continue
        if severity and str(ev.get("severity") or "").lower() != severity.lower():
            continue
        out.append({
            "ts": ev.get("ts"), "host": ev.get("host"), "user": ev.get("user"),
            "policy": sig.get("policy"), "action": ev.get("action"),
            "severity": ev.get("severity"), "data_class": sig.get("data_class"),
            "destination": sig.get("destination"),
            "destination_type": sig.get("destination_type"),
            "path": sig.get("path"), "validators": sig.get("validators") or [],
            "confidence": sig.get("confidence"), "risk_score": ev.get("risk_score"),
            "detail": ev.get("detail"),
        })
    return _ok({"count": len(out), "events": out})


def t_dlp_endpoint_summary(hours: int = 24) -> dict:
    from . import siem
    cutoff = time.time() - max(1, min(int(hours or 24), 720)) * 3600
    rows = [r for r in siem.search_events(type_="dlp_endpoint", limit=1000)
            if float(r.get("ts") or 0) >= cutoff]
    hosts, policies, classes, actions = {}, {}, {}, {}
    for r in rows:
        try:
            sig = json.loads(r.get("signals_json") or "{}")
        except ValueError:
            sig = {}
        h = str(r.get("host") or sig.get("host") or "?")
        hosts[h] = hosts.get(h, 0) + 1
        p = str(sig.get("policy") or "?")
        policies[p] = policies.get(p, 0) + 1
        c = str(sig.get("data_class") or "?")
        classes[c] = classes.get(c, 0) + 1
        a = str(r.get("action") or "?")
        actions[a] = actions.get(a, 0) + 1

    def top(d):
        return sorted(d.items(), key=lambda kv: -kv[1])[:10]

    return _ok({"hours": int(hours or 24), "events": len(rows),
                "hosts": top(hosts), "policies": top(policies),
                "data_classes": top(classes), "actions": top(actions)})


def t_dlp_endpoint_suppress(kind: str, value: str, policy: str = "",
                            note: str = "") -> dict:
    from . import dlp
    try:
        return _ok(dlp.add_suppression(
            kind, value, policy=policy, note=note or "agent false-positive",
            actor="agent"))
    except ValueError as e:
        raise ToolError(str(e))


# ── Registry ───────────────────────────────────────────────────────────────

TOOLS: dict[str, Tool] = {t.name: t for t in [
    Tool("fleet_list", "Daftar semua server/node fleet yang dikelola (id, host, status).",
         {}, t_fleet_list),
    Tool("ssh_exec", "Jalankan perintah DEFENSIF read-only di node fleet via SSH "
         "(whoami, ps, ss, journalctl, last, cat log, dsb). Scope-locked ROE.",
         {"server_id": {"type": "int", "desc": "id server dari fleet_list", "required": True},
          "command": {"type": "str", "desc": "perintah shell read-only", "required": True}},
         t_ssh_exec),
    Tool("patrol", "Jalankan patroli keamanan pada node fleet (deteksi misconfig/anomali).",
         {"server_id": {"type": "int", "desc": "id server", "required": True}}, t_patrol),
    Tool("intel_lookup", "Cek reputasi/indikator (IP/domain/hash) ke threat intel "
         "(OTX/AbuseIPDB/VT/LeakIX/IPInfo/dst). Kembalikan verdict & sumber.",
         {"indicator": {"type": "str", "desc": "IP/domain/hash yang dicek", "required": True}},
         t_intel_lookup),
    Tool("leakix_search", "Pencarian threat intel LEBAR via LeakIX (premium) pakai YQL. "
         "Cari kebocoran/service di internet: mis '+port:9200 +dataset.infected:true' "
         "(Elasticsearch kena ransom), '+country:Indonesia +plugin:GitConfigPlugin' "
         "(.git terekspos di Indonesia), '+host:target.go.id'. scope: leak|service.",
         {"query": {"type": "str", "desc": "query YQL LeakIX", "required": True},
          "scope": {"type": "str", "desc": "leak atau service (default leak)", "required": False},
          "limit": {"type": "int", "desc": "maks hasil (default 10)", "required": False}},
         t_leakix_search),
    Tool("state", "Snapshot state operasi: findings, alerts, actions, aset.", {}, t_state),
    Tool("alerts", "Daftar alert terbaru dari live feed.",
         {"limit": {"type": "int", "desc": "jumlah maks (default 20)", "required": False}}, t_alerts),
    Tool("read_file", "Baca file laporan/artefak panel (dibatasi ke dir reports).",
         {"path": {"type": "str", "desc": "path file di bawah reports dir", "required": True}}, t_read_file),
    Tool("propose_block", "Usulkan pemblokiran IP jahat — masuk antrean HITL, "
         "operator manusia yang menyetujui. Jangan untuk host di luar ROE.",
         {"ip": {"type": "str", "desc": "IP yang diusulkan diblok", "required": True},
          "reason": {"type": "str", "desc": "alasan teknis", "required": True},
          "ttl": {"type": "int", "desc": "detik (default 600)", "required": False}},
         t_propose_block),
    # ── 0-Day Radar: agent self-crawl semua sumber CVE ──
    Tool("radar_cve", "Detail PENUH satu CVE (atau keyword bebas) dari 0-Day Radar: "
         "gabungan NVD (CVSS/CWE/CPE + affected_versions = rentang versi rentan untuk "
         "dibandingkan dengan versi di server), CISA KEV (sedang dieksploitasi?), Exploit-DB "
         "(exploit publik), GitHub PoC, dan ValtersIT (EPSS/vector/refs). Pakai untuk "
         "pertanyaan 'apa itu CVE-XXXX-YYYY' atau 'jelaskan copy-fail'. SELALU baca "
         "affected_versions untuk validasi versi yang benar.",
         {"query": {"type": "str", "desc": "CVE ID atau keyword, mis 'CVE-2024-21413' / 'dirty pipe'", "required": True}},
         t_radar_cve),
    Tool("radar_search", "Cari keyword BEBAS lintas sumber CVE (GitHub PoC + Exploit-DB + "
         "NVD sekaligus), hasil digabung & di-flag KEV. Pakai untuk riset topik/produk, "
         "mis 'cyberpanel', 'fortinet rce', 'copyparty'.",
         {"keyword": {"type": "str", "desc": "kata kunci topik/produk/CVE", "required": True}},
         t_radar_search),
    Tool("radar_vendor", "CVE terbaru untuk SATU vendor teknologi dari ValtersIT "
         "(900+ vendor: microsoft, cisco, cyberpanel, cpanel, plesk, proxmox, fortinet, "
         "kubernetes, ...). Kembalikan CVE + CVSS + EPSS + status patch + flag KEV.",
         {"vendor": {"type": "str", "desc": "nama vendor (slug), mis 'cyberpanel', 'microsoft'", "required": True}},
         t_radar_vendor),
    Tool("radar_feed", "Feed 0-day TERKURASI (CVE terbaru yang sedang naik/diekspoitasi), "
         "bisa difilter kategori (rce, privilege-escalation, sqli, xss, auth-bypass, dsb) "
         "dan vendor. Pakai untuk '0-day apa yang sedang aktif minggu ini'.",
         {"days": {"type": "int", "desc": "rentang hari ke belakang (default 14)", "required": False},
          "category": {"type": "str", "desc": "kategori jenis serangan (opsional)", "required": False},
           "vendor": {"type": "str", "desc": "filter vendor (opsional)", "required": False}},
          t_radar_feed),
    Tool("fleet_recon", "Recon MENYELURUH satu node fleet via SSH — auto-deteksi "
         "webserver/webroot (bukan /var/www/html kosong), stack (Node/PM2/PHP/CyberPanel), "
         "kernel + kandidat CVE/LPE, PHP webshell, domain→docroot, proses & koneksi "
         "mencurigakan, SSH bruteforce dari log, dan LeakIX exposure. Hasil ter-index "
         "sebagai asset. Pakai untuk 'petakan server X' atau 'cek anomali di node Y'.",
         {"server_id": {"type": "int", "desc": "id server dari fleet_list", "required": True}},
         t_fleet_recon),
    Tool("fleet_quarantine", "KARANTINA file berbahaya (webshell/backdoor) di node fleet — "
         "pindahkan ke agent quarantine dir agar tak bisa dieksekusi. TINDAKAN NYATA "
         "yang tercatat audit. Pakai HANYA bila recon/patrol menemukan file mencurigakan.",
         {"server_id": {"type": "int", "desc": "id server", "required": True},
          "path": {"type": "str", "desc": "path file yang dikarantina", "required": True}},
         t_fleet_quarantine),
    Tool("fleet_remediate", "BERSIHKAN ancaman TUNTAS di node fleet: stop+disable systemd "
         "service persistence, kill semua proses terkait, quarantine binary + file service. "
         "Pakai untuk miner/backdoor PERSISTENT yang respawn setelah binary dikarantina "
         "(mis 'xmrig', 'gs-dbus', 'kinsing'). LENGKAP, bukan sekadar quarantine file.",
         {"server_id": {"type": "int", "desc": "id server", "required": True},
          "target": {"type": "str", "desc": "nama proses/service/binary (mis 'xmrig')", "required": True}},
         t_fleet_remediate),
    Tool("fleet_affected", "PETAKAN CVE/kerentanan (0-day/LPE/dll) ke SERVER FLEET yang "
         "terdampak: match keyword/vendor/produk ke stack+kernel+webroot tiap node (dari recon), "
         "lalu VALIDASI via SSH (cek versi binary/file rentan beneran ada) sebagai bukti "
         "terdampak/tidak. Pakai untuk jawab 'server mana yang kena CVE-X' atau 'LPE terbaru "
         "ngaruh ke node mana'. WAJIB dipakai bila user tanya dampak CVE ke server kita.",
         {"cve": {"type": "str", "desc": "CVE id (mis CVE-2024-21762)", "required": False},
          "vendor": {"type": "str", "desc": "vendor/produk (mis nginx, node)", "required": False},
          "product": {"type": "str", "desc": "produk spesifik", "required": False},
          "keyword": {"type": "str", "desc": "keyword bebas (mis 'sudo', 'linux kernel')", "required": False},
          "validate": {"type": "bool", "desc": "true=SSH validasi versi/file di node match", "required": False}},
          t_fleet_affected),
    Tool("sandbox_submit", "Submit sampel (base64) ke Malware Analysis Sandbox — analisis "
         "statis TERISOLASI (sampel tidak dieksekusi). Bongkar binary/script mencurigakan "
         "yang ditemukan di fleet untuk tahu isi, behavior, dan koneksi C2-nya.",
         {"filename": {"type": "str", "desc": "nama file sampel", "required": True},
          "content_b64": {"type": "str", "desc": "isi file dalam base64", "required": True}},
         t_sandbox_submit),
    Tool("sandbox_analyze", "Jalankan analisis sandbox untuk job_id: Go/ELF/PE parse, "
         "network IOC (IP/domain/C2/onion), behavioral inference, reverse engineering, "
         "VirusTotal cross-check.",
         {"job_id": {"type": "str", "desc": "job id dari sandbox_submit", "required": True}},
         t_sandbox_analyze),
    Tool("sandbox_result", "Ambil hasil analisis sandbox (indicators, network IOC, behavior, "
         "VT verdict, chain-of-custody).",
         {"job_id": {"type": "str", "desc": "job id sandbox", "required": True}},
         t_sandbox_result),
    Tool("dlp_endpoint_events", "Baca event DLP endpoint Windows terbaru (host, user, policy, "
         "destination, validator, confidence). Filter opsional per host/user/policy/severity.",
         {"limit": {"type": "int", "desc": "maks event (default 30, cap 200)", "required": False},
          "host": {"type": "str", "desc": "filter substring host", "required": False},
          "user": {"type": "str", "desc": "filter substring user", "required": False},
          "policy": {"type": "str", "desc": "filter substring policy", "required": False},
          "severity": {"type": "str", "desc": "low|medium|high|critical", "required": False}},
         t_dlp_endpoint_events),
    Tool("dlp_endpoint_summary", "Ringkas DLP endpoint: jumlah event, host teratas, policy, "
         "kelas data, dan aksi. Pakai untuk triase cepat sebelum membaca event detail.",
         {"hours": {"type": "int", "desc": "rentang jam (default 24)", "required": False}},
         t_dlp_endpoint_summary),
    Tool("dlp_endpoint_suppress", "Tambahkan suppression false-positive DLP endpoint "
         "(kind: user|policy|pattern|sender_domain|recipient_domain|url_domain). "
         "Hanya setelah bukti jelas bahwa event adalah positif palsu.",
         {"kind": {"type": "str", "desc": "jenis suppression", "required": True},
          "value": {"type": "str", "desc": "nilai yang dikecualikan", "required": True},
          "policy": {"type": "str", "desc": "batasi ke policy tertentu (opsional)", "required": False},
          "note": {"type": "str", "desc": "alasan/bukti", "required": False}},
         t_dlp_endpoint_suppress),
]}


def schemas() -> list[dict]:
    return [t.schema() for t in TOOLS.values()]


def call(name: str, args: dict, actor: str = "agent") -> dict:
    """Eksekusi tool dengan audit + penanganan error yang aman. Tidak pernah raise keluar."""
    t0 = time.time()
    tool = TOOLS.get(name)
    if not tool:
        return {"ok": False, "error": f"tool tak dikenal: {name}"}
    # konteks SSH untuk progress UI: resolve nama server + perintah yang dijalankan
    server_label, command = _ssh_context(name, args)
    from . import agent_progress
    agent_progress.emit("ssh" if server_label else "tool", "start", tool=name,
                        server=server_label, command=command,
                        summary=_step_summary(name, args, server_label))
    try:
        # filter argumen ke yang dideklarasikan — cegah injeksi arg tak terduga
        clean = {k: v for k, v in (args or {}).items() if k in tool.args}
        res = tool.fn(**clean)
        ok = res.get("ok", True) if isinstance(res, dict) else True
        events.audit(actor, "TOOL_CALL", f"{name}({json.dumps(clean)[:200]}) -> ok "
                     f"({time.time()-t0:.1f}s)")
        agent_progress.emit("ssh" if server_label else "tool", "done", tool=name,
                            server=server_label, command=command, ok=ok,
                            summary=_result_brief(name, res))
        return res if isinstance(res, dict) else _ok(res)
    except scope.ScopeViolation as e:
        events.audit(actor, "TOOL_REFUSED", f"{name}: SCOPE {e}")
        agent_progress.emit("tool", "done", tool=name, server=server_label,
                            ok=False, error=f"SCOPE-LOCK: {e}")
        return {"ok": False, "error": f"SCOPE-LOCK: {e}"}
    except ToolError as e:
        events.audit(actor, "TOOL_REFUSED", f"{name}: {e}")
        agent_progress.emit("tool", "done", tool=name, server=server_label,
                            ok=False, error=str(e))
        return {"ok": False, "error": str(e)}
    except Exception as e:  # jangan bocorkan traceback ke LLM
        events.audit(actor, "TOOL_ERROR", f"{name}: {type(e).__name__}: {e}")
        agent_progress.emit("tool", "done", tool=name, server=server_label,
                            ok=False, error=f"{type(e).__name__}: {e}")
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def _ssh_context(name: str, args: dict) -> tuple[str | None, str | None]:
    """Resolve (nama server, perintah) untuk tool yang menyentuh node via SSH."""
    args = args or {}
    server_label = None
    sid = args.get("server_id")
    if sid is not None:
        try:
            server_label = fleet._server(int(sid)).get("name")
        except Exception:
            server_label = f"server#{sid}"
    command = args.get("command") or args.get("path") or args.get("target")
    if name in ("ssh_exec", "fleet_recon", "fleet_quarantine", "fleet_remediate", "patrol"):
        return server_label, (str(command) if command else None)
    return None, None


def _step_summary(name: str, args: dict, server: str | None) -> str:
    """Narasi langkah untuk UI progress: 'masuk testing1 → recon'."""
    if name == "ssh_exec":
        return f"SSH ke {server}: jalankan perintah"
    if name == "fleet_recon":
        return f"Recon menyeluruh {server} (webroot/stack/webshell/log)"
    if name == "fleet_quarantine":
        return f"Karantina {args.get('path')} di {server}"
    if name == "fleet_remediate":
        return f"Remediasi tuntas '{args.get('target')}' di {server}"
    if name == "fleet_list":
        return "Daftar node fleet yang dikelola"
    if name == "patrol":
        return f"Patrol integritas file di {server}"
    if name in ("intel_lookup", "leakix_search"):
        return f"Threat-intel lookup: {args.get('indicator') or args.get('query')}"
    if name.startswith("radar_"):
        return f"0-Day Radar: {args.get('query') or args.get('keyword') or args.get('vendor') or 'feed'}"
    return f"menjalankan {name}"


def _result_brief(name: str, res) -> str:
    """Ringkas hasil tool untuk progress UI (1 kalimat)."""
    if not isinstance(res, dict):
        return "selesai"
    d = res.get("data") if res.get("ok") else res
    if not isinstance(d, dict):
        return "selesai"
    if name == "fleet_recon" and isinstance(d.get("asset"), dict):
        a = d["asset"]
        return (f"webroot={a.get('primary_webroot')} stack={a.get('stack_keys')} "
                f"webshell={a.get('webshell_count')} cve={len(a.get('cve_hints', []))}")
    if name == "fleet_quarantine":
        return f"terkarantina -> {d.get('quarantined_to')}" if d.get("ok") else str(d)[:120]
    if name == "fleet_remediate":
        return f"aksi={len(d.get('actions', []))} quarantined={len(d.get('quarantined', []))}"
    if name == "fleet_list" and isinstance(d, list):
        return f"{len(d)} node"
    out = d.get("out") or d.get("summary") or ""
    return str(out)[:160] if out else "selesai"
