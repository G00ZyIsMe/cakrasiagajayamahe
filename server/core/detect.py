"""Rule-based detection engine — pure functions, no DB access.

Desain anti false-positive:
  - Setiap rule hanya menerima event terstruktur (bukan teks bebas).
  - Aturan kuantitatif memakai ambang tinggi + jendela waktu sempit.
  - Signature SQLi hanya pola kuat (UNION SELECT, sleep(), information_schema,
    tautologi berkutip) dan wajib berada di nilai parameter, bukan di path.
  - FIM mengabaikan file volatil, proses package-manager, dan perubahan mtime
    tanpa perubahan hash.
  - Rootkit hanya bereaksi pada indikator eksak; LD_PRELOAD kosong diabaikan.
  - Malware berbasis hash exact (zero FP) + kombinasi >=2 sinyal perilaku.
  - Allowlist (IP/CIDR/user/path/proses/hash) diperiksa sebelum rule berjalan.
  - Dedup/cooldown ditangani pemanggil (siem.py) per rule+entity.

Event schema (semua field opsional kecuali type):
  {ts,type,source,host,...}
  auth    : action, src_ip, user, service
  http    : method, path, query, body, status, src_ip
  network : action, src_ip, dst_ip, dst_port
  fim     : path, change, old_sha256, new_sha256, process, user
  rootkit : indicator, path, detail
  file    : path, sha256, size
  behavior: signals[list], process
"""
from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import time
import urllib.parse
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field

SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

RULES = {
    "AUTH-BRUTE-001": {
        "name": "Brute force autentikasi",
        "category": "credential",
        "severity": "high",
        "description": ">=8 kegagalan/lockout login dari satu IP dalam 60 detik (>=20 = high).",
    },
    "WEB-SQLI-001": {
        "name": "SQL injection pada parameter",
        "category": "web",
        "severity": "high",
        "description": "Pola injeksi kuat di nilai parameter query/body.",
    },
    "NET-SCAN-001": {
        "name": "Attack surface scanning",
        "category": "network",
        "severity": "medium",
        "description": ">=15 port tujuan berbeda dari satu IP dalam 30 detik.",
    },
    "FIM-SENS-001": {
        "name": "Perubahan file sensitif",
        "category": "integrity",
        "severity": "high",
        "description": "Modify/delete pada path kritis oleh proses non-package-manager.",
    },
    "ROOTKIT-001": {
        "name": "Indikator rootkit",
        "category": "malware",
        "severity": "high",
        "description": "LD_PRELOAD non-kosong, path rootkit dikenal, atau proses tersembunyi.",
    },
    "MALWARE-HASH-001": {
        "name": "Hash malware dikenal",
        "category": "malware",
        "severity": "critical",
        "description": "SHA-256 file cocok dengan definisi known-bad.",
    },
    "MALWARE-BEHAV-001": {
        "name": "Rantai perilaku malware",
        "category": "malware",
        "severity": "high",
        "description": ">=2 sinyal perilaku berisiko tinggi pada satu host/proses.",
    },
    "NET-DNS-C2-001": {
        "name": "DNS command & control",
        "category": "c2",
        "severity": "high",
        "description": "Beaconing periodik atau tunneling DNS (label panjang/entropi tinggi/TXT masif).",
    },
    "NET-LATERAL-001": {
        "name": "Gerakan lateral SMB",
        "category": "lateral",
        "severity": "high",
        "description": "Scan SMB ke banyak host internal atau akses admin share (ADMIN$/C$/IPC$).",
    },
    "NET-EXFIL-001": {
        "name": "Eksfiltrasi data keluar",
        "category": "exfiltration",
        "severity": "high",
        "description": "Volume upload besar ke tujuan eksternal dalam jendela pendek.",
    },
    "HUNT-ALERT-001": {
        "name": "Saved hunt melewati ambang",
        "category": "hunting",
        "severity": "medium",
        "description": "Hasil saved query SIEM >= ambang yang ditetapkan analis.",
    },
    "SOURCE-SILENT-001": {
        "name": "Sumber telemetri diam",
        "category": "telemetry",
        "severity": "medium",
        "description": "Sumber aktif tidak mengirim event >15 menit.",
    },
    "PAM-ROTATE-001": {  # CAKRA-62
        "name": "Rotasi password server gagal",
        "category": "pam",
        "severity": "high",
        "description": "Rotasi password server (Akses server) gagal; cek hasil rotasi di halaman Akses server.",
    },
    "PAM-DIRECT-001": {  # CAKRA-84
        "name": "Terminal server dibuka langsung",
        "category": "pam",
        "severity": "medium",
        "description": "Admin membuka terminal server tanpa permintaan akses (Buka terminal). "
                       "Cek alasan dan rekaman sesinya di halaman Akses server.",
    },
    "DECEPTION-001": {
        "name": "Canary file diakses",
        "category": "deception",
        "severity": "high",
        "description": "File umpan (canary) yang tidak punya penggunaan sah disentuh.",
    },
    "DECEPTION-002": {
        "name": "Honeytoken credential dipakai",
        "category": "deception",
        "severity": "high",
        "description": "Kredensial umpan dipakai untuk autentikasi.",
    },
    "UEBA-ANOMALY-001": {
        "name": "Anomali perilaku user",
        "category": "ueba",
        "severity": "medium",
        "description": "Login di luar jam baseline, IP baru, atau lonjakan frekuensi.",
    },
    "OT-ANOMALY-001": {
        "name": "Perintah tulis OT tidak sah",
        "category": "ot",
        "severity": "high",
        "description": "Modbus/DNP3 write command dengan penanda authorized=false.",
    },
    "IOC-MATCH-001": {
        "name": "Kontak dengan IoC dikenal",
        "category": "intel",
        "severity": "high",
        "description": "IP/domain pada feed intelijen muncul di event jaringan atau DNS.",
    },
    "DLP-EMAIL-001": {
        "name": "Data sensitif keluar via email",
        "category": "dlp",
        "severity": "high",
        "description": "Email eksternal dengan label sensitif, atau diblokir/dikarantina gateway.",
    },
    "DLP-WEB-001": {
        "name": "Unggahan data sensitif ke web/CASB",
        "category": "dlp",
        "severity": "high",
        "description": "Aksi gateway block/quarantine/report pada unggahan dengan sinyal sensitif.",
    },
    "DLP-ENDPOINT-001": {
        "name": "Data sensitif keluar dari endpoint Windows",
        "category": "dlp",
        "severity": "high",
        "description": "Pergerakan data tervalidasi (NIK/Luhn/API key/private key) ke removable, network, cloud, print, clipboard, atau lokasi lokal yang dipantau.",
    },
    "DLP-MALWARE-001": {
        "name": "Malware ditemukan di endpoint Windows",
        "category": "dlp",
        "severity": "high",
        "description": "Agent menilai sebuah file berbahaya atau mencurigakan (daftar hash, Microsoft Defender, script, arsip, PE). File berbahaya dikarantina agent; file tidak pernah diunggah.",
    },
    "DLP-TAMPER-001": {
        "name": "Percobaan mencopot agen DLP",
        "category": "dlp",
        "severity": "high",
        "description": "Uninstall agen DLP dicoba dengan kode yang salah, kedaluwarsa atau sudah dipakai (kode uninstall dibuat admin di Pengaturan > Koneksi). Agen tetap terpasang.",
    },
    "DLP-VOLUME-001": {
        "name": "Pola pelanggaran DLP berulang",
        "category": "dlp",
        "severity": "medium",
        "description": ">=3 pelanggaran DLP oleh satu user dalam 10 menit, minimal 2 policy.",
    },
    "DSPM-SECRET-001": {
        "name": "Secret/kredensial di repositori kritis",
        "category": "dspm",
        "severity": "high",
        "description": "DSPM menemukan private key/cloud key/kartu kredit confidence tinggi.",
    },
}

# ── MITRE ATT&CK mapping ───────────────────────────────────────────────────
# (tactic_id, tactic_name, technique_id, technique_name)
TACTICS = [
    ("TA0043", "Reconnaissance"),
    ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]

MITRE = {
    "AUTH-BRUTE-001": [
        ("TA0006", "Credential Access", "T1110", "Brute Force"),
    ],
    "WEB-SQLI-001": [
        ("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application"),
    ],
    "NET-SCAN-001": [
        ("TA0007", "Discovery", "T1046", "Network Service Discovery"),
        ("TA0043", "Reconnaissance", "T1595", "Active Scanning"),
    ],
    "FIM-SENS-001": [
        ("TA0003", "Persistence", "T1098", "Account Manipulation"),
        ("TA0005", "Defense Evasion", "T1565.001", "Stored Data Manipulation"),
        ("TA0004", "Privilege Escalation", "T1548.003", "Sudo and Sudo Caching"),
    ],
    "ROOTKIT-001": [
        ("TA0005", "Defense Evasion", "T1014", "Rootkit"),
    ],
    "MALWARE-HASH-001": [
        ("TA0002", "Execution", "T1204.002", "Malicious File"),
    ],
    "MALWARE-BEHAV-001": [
        ("TA0003", "Persistence", "T1543", "Create or Modify System Process"),
        ("TA0005", "Defense Evasion", "T1055", "Process Injection"),
        ("TA0006", "Credential Access", "T1003", "OS Credential Dumping"),
    ],
    "NET-DNS-C2-001": [
        ("TA0011", "Command and Control", "T1071.004", "DNS"),
    ],
    "NET-LATERAL-001": [
        ("TA0008", "Lateral Movement", "T1021.002", "SMB/Windows Admin Shares"),
        ("TA0007", "Discovery", "T1018", "Remote System Discovery"),
        ("TA0009", "Collection", "T1039", "Data from Network Shared Drive"),
    ],
    "NET-EXFIL-001": [
        ("TA0010", "Exfiltration", "T1041", "Exfiltration Over C2 Channel"),
    ],
    "IOC-MATCH-001": [
        ("TA0011", "Command and Control", "T1071", "Application Layer Protocol"),
        ("TA0002", "Execution", "T1204.002", "Malicious File"),
    ],
    "HUNT-ALERT-001": [
        ("TA0007", "Discovery", "T1087", "Account Discovery"),
    ],
    "SOURCE-SILENT-001": [
        ("TA0005", "Defense Evasion", "T1562.006", "Indicator Blocking"),
    ],
    "PAM-ROTATE-001": [  # CAKRA-62: a privileged password that did not rotate stays valid
        ("TA0003", "Persistence", "T1098", "Account Manipulation"),
    ],
    "PAM-DIRECT-001": [  # CAKRA-84: privileged shell without a second person
        ("TA0001", "Initial Access", "T1078", "Valid Accounts"),
    ],
    "DECEPTION-001": [
        ("TA0007", "Discovery", "T1083", "File and Directory Discovery"),
    ],
    "DECEPTION-002": [
        ("TA0001", "Initial Access", "T1078", "Valid Accounts"),
    ],
    "UEBA-ANOMALY-001": [
        ("TA0001", "Initial Access", "T1078", "Valid Accounts"),
    ],
    "OT-ANOMALY-001": [
        ("TA0040", "Impact", "T0855", "Unauthorized Command Message"),
    ],
    "DLP-EMAIL-001": [
        ("TA0010", "Exfiltration", "T1048", "Exfiltration Over Alternative Protocol"),
        ("TA0009", "Collection", "T1114", "Email Collection"),
    ],
    "DLP-WEB-001": [
        ("TA0010", "Exfiltration", "T1567", "Exfiltration Over Web Service"),
        ("TA0009", "Collection", "T1213", "Data from Information Repositories"),
    ],
    "DLP-ENDPOINT-001": [
        ("TA0010", "Exfiltration", "T1052.001", "Exfiltration over USB"),
        ("TA0010", "Exfiltration", "T1048", "Exfiltration Over Alternative Protocol"),
        ("TA0010", "Exfiltration", "T1567", "Exfiltration Over Web Service"),
    ],
    "DLP-MALWARE-001": [
        ("TA0001", "Initial Access", "T1091", "Replication Through Removable Media"),
        ("TA0002", "Execution", "T1204.002", "User Execution: Malicious File"),
    ],
    "DLP-TAMPER-001": [
        ("TA0005", "Defense Evasion", "T1562.001", "Impair Defenses: Disable or Modify Tools"),
    ],
    "DLP-VOLUME-001": [
        ("TA0010", "Exfiltration", "T1020", "Automated Exfiltration"),
    ],
    "DSPM-SECRET-001": [
        ("TA0009", "Collection", "T1213", "Data from Information Repositories"),
        ("TA0006", "Credential Access", "T1552.001", "Credentials In Files"),
    ],
}

# ── SQLi signature: hanya pola kuat ─────────────────────────────────────────
# Tiap pola wajib memuat bentuk serangan, bukan sekadar kata kunci: pencarian
# manusia seperti "union select example" atau "sleep() docs" tidak boleh alert.
_SQLI_STRONG = [
    ("union_select", re.compile(
        r"(?i)(?:[\d'\"\)]|%27|%22)\s*union\s+(?:all\s+)?select\b")),
    ("union_select", re.compile(
        r"(?i)\bunion\s+(?:all\s+)?select\s+"
        r"(?:null|@@|\d+\s*,|user\s*\(|version\s*\(|database\s*\(|"
        r"group_concat|table_name|column_name|password)")),
    ("time_based", re.compile(r"(?i)\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d")),
    ("time_based", re.compile(r"(?i)\bwaitfor\s+delay\s+['\"]?\d")),
    ("metadata", re.compile(r"(?i)(?:\bfrom|\bjoin|,)\s*information_schema\b")),
    ("file_access", re.compile(r"(?i)\bload_file\s*\(\s*(?:['\"]|0x)")),
    ("file_access", re.compile(r"(?i)\binto\s+(?:out|dump)file\s+(?:['\"]|0x)")),
    ("tautology", re.compile(r"(?i)(?:'|%27)\s*(?:or|and)\s*(?:'|%27)?\d+(?:'|%27)?\s*=\s*(?:'|%27)?\d+")),
    ("ddl", re.compile(r"(?i);\s*(?:drop|truncate|alter)\s+table\b")),
]

# ── FIM policy ─────────────────────────────────────────────────────────────
_FIM_IGNORE_GLOBS = [
    "/proc/*", "/sys/*", "/dev/*", "/run/*", "/tmp/*", "/var/tmp/*",
    "/var/cache/*", "/var/log/*", "/var/lib/*",
    "/etc/ld.so.cache", "/etc/mtab", "/etc/resolv.conf", "/etc/adjtime",
    "/etc/localtime", "/etc/timezone", "/etc/hostname", "/etc/ssl/certs/*",
    "/etc/ca-certificates.conf",
    # Volatile oleh DHCP/NetworkManager/Docker/VPN dan clone VM. DNS hijack
    # dinilai dari sumber resolver/jaringan yang punya atribusi proses, bukan
    # dari polling FIM tanpa proses.
    "/etc/hosts", "/etc/machine-id", "/etc/ssh/ssh_host_*",
]
_FIM_CRIT_EXACT = {
    "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/sudoers",
    "/etc/ld.so.preload", "/etc/ssh/sshd_config", "/etc/pam.d/sshd",
    "/etc/pam.d/system-auth", "/etc/security/access.conf",
}
_FIM_CRIT_PREFIX = (
    "/etc/cron", "/etc/sudoers.d/", "/etc/systemd/system/", "/etc/systemd/user/",
    "/etc/profile.d/", "/etc/rc.local", "/var/spool/cron/",
    "/etc/ssh/sshd_config.d/", "/etc/pam.d/",
)
_FIM_MED_PREFIX = (
    # /etc/ sengaja tidak dimasukkan: editor konfigurasi rutin tanpa atribusi
    # proses akan menjadi false positive. Path kritis /etc ditangani exact/prefix
    # di atas.
    "/boot/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
    "/usr/local/bin/", "/usr/local/sbin/", "/lib/systemd/", "/etc/init.d/",
)
_PKG_PROCESSES = {
    "apt", "apt-get", "dpkg", "unattended-upgrade", "yum", "dnf", "rpm",
    "pacman", "snapd", "zypper", "apk", "emerge", "portage", "pkg",
}

_KNOWN_ROOTKIT_PATHS = {
    "/usr/lib/libprocesshider.so", "/usr/local/lib/libprocesshider.so",
    "/lib/libprocesshider.so", "/usr/lib/libjdkstat.so",
    "/dev/.udev/rules.d/root.rules",
}
_HIGH_RISK_SIGNALS = {
    "persistence_cron", "persistence_ssh_key", "persistence_systemd",
    "ld_preload_write", "credential_dump", "reverse_shell",
    "process_injection", "mass_encrypt",
}


class Allow:
    """Allowlist + rule disable list, dimuat pemanggil dari DB."""

    def __init__(self, data: dict | None = None) -> None:
        data = data or {}
        self.ips = {str(x).strip() for x in data.get("ips", []) if str(x).strip()}
        self.cidrs = []
        for c in data.get("cidrs", []):
            try:
                self.cidrs.append(ipaddress.ip_network(str(c), strict=False))
            except ValueError:
                continue
        self.users = {str(x).lower() for x in data.get("users", [])}
        self.paths = [str(x) for x in data.get("paths", []) if str(x)]
        self.processes = {str(x).lower() for x in data.get("processes", [])}
        self.malware_hashes = {str(x).lower() for x in data.get("malware_hashes", [])}
        self.bad_ips = {str(x).strip() for x in data.get("bad_ips", []) if str(x).strip()}
        self.bad_domains = {str(x).strip().lower().rstrip(".")
                            for x in data.get("bad_domains", []) if str(x).strip()}
        self.disabled_rules = {str(x) for x in data.get("disabled_rules", [])}

    def is_bad_ip(self, ip: str) -> bool:
        return str(ip or "").strip() in self.bad_ips

    def is_bad_domain(self, name: str) -> bool:
        name = str(name or "").strip().lower().rstrip(".")
        while name:  # the name itself, then every parent domain
            if name in self.bad_domains:
                return True
            name = name.partition(".")[2]
        return False

    def ip_direct_ok(self, ip: str) -> bool:
        # Default CIDR allowlist mencakup RFC1918; rule yang justru mencari
        # ancaman dari host internal (DNS C2, lateral SMB, exfil) hanya boleh
        # tunduk pada IP yang di-allowlist eksplisit, bukan CIDR default.
        return str(ip or "").strip() in self.ips

    def ip_ok(self, ip: str) -> bool:
        ip = str(ip or "").strip()
        if not ip:
            return False
        if ip in self.ips:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.cidrs)

    def path_ok(self, path: str) -> bool:
        path = str(path or "")
        return any(fnmatch.fnmatch(path, pat) for pat in self.paths)

    def proc_ok(self, proc: str) -> bool:
        return os.path.basename(str(proc or "")).lower() in self.processes


@dataclass
class Ctx:
    events: list[dict]
    allow: Allow
    now: float
    by_type: dict[str, list[dict]] = field(default_factory=dict)
    cache: dict = field(default_factory=dict)
    # L9/L10: set by ingest. `events` is then the batch that just arrived and
    # `history` the older rows the aggregate rules need. None = evaluate all
    # `events` against `now` (one-shot use).
    history: list[dict] | None = None
    new_ids: set[int] = field(default_factory=set)

    def __post_init__(self) -> None:
        if self.history is not None:
            self.new_ids = {id(ev) for ev in self.events}
            self.events = [*self.history, *self.events]
        for ev in self.events:
            if not isinstance(ev, dict):
                continue
            ev.setdefault("ts", self.now)
            try:
                ev["ts"] = float(ev["ts"])
            except (TypeError, ValueError):
                ev["ts"] = self.now
            self.by_type.setdefault(str(ev.get("type") or "").lower(), []).append(ev)

    def since(self, typ: str, seconds: float) -> list[dict]:
        """Input of an aggregate rule. During ingest there is no floor here:
        _first_burst() cuts the windows at the time of the events themselves."""
        rows = self.by_type.get(typ, [])
        if self.history is not None:
            return rows
        floor = self.now - float(seconds)
        return [e for e in rows if e["ts"] >= floor]

    def fresh(self, typ: str, seconds: float) -> list[dict]:
        """Input of a rule that judges one event at a time. During ingest every
        event is judged once, on arrival, also when an agent delivers it late."""
        if self.history is not None:
            return [e for e in self.by_type.get(typ, []) if id(e) in self.new_ids]
        return self.since(typ, seconds)


def _det(rule_id: str, entity: str, evidence: dict, *, ts: float,
         severity: str | None = None, confidence: float | None = None,
         title: str | None = None) -> dict:
    meta = RULES[rule_id]
    return {
        "ts": ts,
        "rule_id": rule_id,
        "category": meta["category"],
        "severity": severity or meta["severity"],
        "confidence": 0.99 if confidence is None else float(confidence),
        "entity": str(entity),
        "title": title or meta["name"],
        "description": meta["description"],
        "evidence": evidence,
        "mitre": [{"tactic_id": t[0], "tactic": t[1],
                   "technique_id": t[2], "technique": t[3]}
                  for t in MITRE.get(rule_id, [])],
    }


# Aggregate rules: event type -> (window in seconds, grouping column). Ingest loads
# exactly this much history for the groups that occur in the batch (siem._history).
# The window of the dlp types is the `volume_window` setting.
HISTORY = {
    "auth": (60, "src_ip"),
    "network": (300, "src_ip"),
    "dns": (300, "src_ip"),
    "behavior": (120, ""),
}
DLP_TYPES = ("dlp_email", "dlp_web", "dlp_endpoint")
MAX_VOLUME_WINDOW = 86400
_AUTH_FAIL = ("fail", "failed", "failure", "invalid", "locked")


def _first_burst(ctx: Ctx, evs: list[dict], seconds: float, judge,
                 monotone: bool = True) -> list[dict]:
    """Judge one group over every window of `seconds` that holds a new event, newest
    first; returns the first hit. Windows end at the time of an event, so a backlog
    delivered late is judged like it was when it happened.

    monotone: more events can only make the rule fire. Then one wider window proves
    that none of the windows inside it fires, which keeps large groups cheap."""
    if ctx.history is None:
        det = judge(evs)
        return [det] if det else []
    evs = sorted(evs, key=lambda e: e["ts"])
    times = [e["ts"] for e in evs]
    fresh = [e["ts"] for e in evs if id(e) in ctx.new_ids]
    if not fresh:
        return []

    def at(i: int) -> dict | None:
        start = times[i] - seconds
        if bisect_right(fresh, times[i]) <= bisect_left(fresh, start):
            return None
        return judge(evs[bisect_left(times, start):i + 1])

    hi = len(evs) - 1
    while hi >= 0 and times[hi] >= fresh[0]:
        low = bisect_right(times, times[hi] - seconds / 2.0) - 1
        if monotone:
            wide = judge(evs[bisect_left(times, times[hi] - 1.5 * seconds):hi + 1])
            ends = range(hi, low, -1) if wide else ()
        else:
            ends = range(hi, low, -1) if len(evs) <= 64 else (hi,)
        for i in ends:
            det = at(i)
            if det:
                return [det]
        hi = low
    return []


def _rule_bruteforce(ctx: Ctx) -> list[dict]:
    # Lockout ikut dihitung: limiter panel membalas 429 sebelum 8 kegagalan
    # password tercapai, jadi tanpa ini brute force panel tidak pernah terlihat.
    fails = [e for e in ctx.since("auth", 60)
             if str(e.get("action") or "").lower() in _AUTH_FAIL]
    groups: dict[str, list[dict]] = {}
    for e in fails:
        ip = str(e.get("src_ip") or "").strip()
        if not ip or ctx.allow.ip_ok(ip):
            continue
        groups.setdefault(ip, []).append(e)

    def judge(ip: str, evs: list[dict]) -> dict | None:
        n = len(evs)
        if n < 8:
            return None
        sev = "high" if n >= 20 else "medium"
        users = sorted({str(e.get("user") or "?") for e in evs})[:6]
        services = sorted({str(e.get("service") or "?") for e in evs})[:4]
        hosts: dict[str, int] = {}
        for e in evs:
            h = str(e.get("host") or "").strip()
            if h:
                hosts[h] = hosts.get(h, 0) + 1
        host = max(hosts, key=hosts.get) if hosts else ""
        locked = sum(1 for e in evs
                     if str(e.get("action") or "").lower() == "locked")
        return _det("AUTH-BRUTE-001", ip, {
            "attempts": n, "failed": n - locked, "locked": locked,
            "window_sec": 60, "users": users,
            "services": services, "host": host,
        }, ts=max(e["ts"] for e in evs), severity=sev,
            confidence=0.96 if n >= 20 else 0.9)

    out = []
    for ip, evs in groups.items():
        out.extend(_first_burst(ctx, evs, 60, lambda w, ip=ip: judge(ip, w)))
    return out


def _decode_params(ev: dict) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for blob in (ev.get("query"), ev.get("body")):
        if not blob:
            continue
        text = urllib.parse.unquote_plus(str(blob))
        for chunk in text.split("&"):
            if "=" not in chunk:
                continue
            k, v = chunk.split("=", 1)
            pairs.append((k[:64], v[:4096]))
    return pairs


def _rule_sqli(ctx: Ctx) -> list[dict]:
    out = []
    for ev in ctx.fresh("http", 300):
        if ctx.allow.ip_ok(str(ev.get("src_ip") or "")):
            continue
        pairs = _decode_params(ev)
        if not pairs:
            continue
        for key, val in pairs:
            for label, pat in _SQLI_STRONG:
                m = pat.search(val)
                if not m:
                    continue
                out.append(_det("WEB-SQLI-001", "%s %s" % (ev.get("method", "?"), ev.get("path", "?")), {
                    "param": key, "payload": val[:512], "signature": label,
                    "matched": m.group(0)[:160], "method": ev.get("method", ""),
                    "path": ev.get("path", ""), "status": ev.get("status"),
                    "src_ip": ev.get("src_ip", ""),
                }, ts=ev["ts"], confidence=0.97))
                break
            else:
                continue
            break
    return out


def _rule_portscan(ctx: Ctx) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for e in ctx.since("network", 30):
        ip = str(e.get("src_ip") or "").strip()
        if not ip or e.get("dst_port") is None or ctx.allow.ip_ok(ip):
            continue
        groups.setdefault(ip, []).append(e)

    def judge(ip: str, evs: list[dict]) -> dict | None:
        ports: dict[int, float] = {}
        for e in evs:
            try:
                port = int(e.get("dst_port"))
            except (TypeError, ValueError):
                continue
            ports[port] = max(ports.get(port, 0), e["ts"])
        n = len(ports)
        if n < 15:
            return None
        sev = "high" if n >= 40 else "medium"
        sample = sorted(ports)[:12]
        return _det("NET-SCAN-001", ip, {
            "distinct_ports": n, "window_sec": 30,
            "sample_ports": sample, "src_ip": ip,
        }, ts=max(ports.values()), severity=sev,
            confidence=0.95 if n >= 40 else 0.85)

    out = []
    for ip, evs in groups.items():
        if len(evs) >= 15:
            out.extend(_first_burst(ctx, evs, 30, lambda w, ip=ip: judge(ip, w)))
    return out


def _fim_severity(path: str) -> str | None:
    p = str(path or "").replace("\\", "/")
    if not p:
        return None
    if p in _FIM_CRIT_EXACT:
        return "high"
    if p.startswith(_FIM_CRIT_PREFIX):
        return "high"
    if "/.ssh/" in p and p.endswith(("authorized_keys", "authorized_keys2")):
        return "high"
    if p.startswith(_FIM_MED_PREFIX):
        return "medium"
    return None


def _rule_fim(ctx: Ctx) -> list[dict]:
    out = []
    for ev in ctx.fresh("fim", 300):
        path = str(ev.get("path") or "")
        if not path:
            continue
        if any(fnmatch.fnmatch(path, g) for g in _FIM_IGNORE_GLOBS):
            continue
        if ctx.allow.path_ok(path):
            continue
        proc = os.path.basename(str(ev.get("process") or "")).lower()
        if proc in _PKG_PROCESSES:
            # Upgrade paket menyentuh /usr/bin, /etc/pam.d, unit systemd, dst.
            # Tanpa pengecualian ini setiap apt/dpkg run jadi false positive.
            continue
        if ctx.allow.proc_ok(proc):
            continue
        change = str(ev.get("change") or "").lower()
        if change not in ("modify", "delete", "create", "move", "rename"):
            continue
        old = str(ev.get("old_sha256") or "")
        new = str(ev.get("new_sha256") or "")
        if change == "modify" and old and new and old == new:
            continue  # mtime-only touch, bukan perubahan konten
        sev = _fim_severity(path)
        if not sev:
            continue
        out.append(_det("FIM-SENS-001", path, {
            "path": path, "change": change, "old_sha256": old[:64],
            "new_sha256": new[:64], "process": str(ev.get("process") or ""),
            "user": str(ev.get("user") or ""), "host": str(ev.get("host") or ""),
        }, ts=ev["ts"], severity=sev, confidence=0.98))
    return out


def _rule_rootkit(ctx: Ctx) -> list[dict]:
    out = []
    for ev in ctx.fresh("rootkit", 600):
        indicator = str(ev.get("indicator") or "").lower()
        path = str(ev.get("path") or "")
        if ctx.allow.path_ok(path):
            continue
        if indicator == "ld_preload":
            content = str(ev.get("detail") or "").strip()
            if not content:
                continue  # file kosong = normal, jangan alert
            out.append(_det("ROOTKIT-001", path or "/etc/ld.so.preload", {
                "indicator": "ld_preload", "path": path or "/etc/ld.so.preload",
                "content": content[:512], "host": str(ev.get("host") or ""),
            }, ts=ev["ts"], severity="medium", confidence=0.85))
        elif indicator == "known_path" and path in _KNOWN_ROOTKIT_PATHS:
            out.append(_det("ROOTKIT-001", path, {
                "indicator": "known_path", "path": path,
                "host": str(ev.get("host") or ""),
            }, ts=ev["ts"], severity="high", confidence=0.98))
        elif indicator == "hidden_process":
            detail = str(ev.get("detail") or "").lower()
            if "not_in_ps" not in detail and "hidden" not in detail:
                continue
            out.append(_det("ROOTKIT-001", str(ev.get("detail") or "process"), {
                "indicator": "hidden_process", "detail": str(ev.get("detail") or "")[:512],
                "host": str(ev.get("host") or ""),
            }, ts=ev["ts"], severity="high", confidence=0.9))
    return out


def _rule_malware_hash(ctx: Ctx) -> list[dict]:
    out = []
    if not ctx.allow.malware_hashes:
        return out
    for ev in ctx.fresh("file", 3600):
        sha = str(ev.get("sha256") or "").lower().strip()
        if sha and sha in ctx.allow.malware_hashes:
            out.append(_det("MALWARE-HASH-001", sha, {
                "sha256": sha, "path": str(ev.get("path") or ""),
                "size": ev.get("size"), "host": str(ev.get("host") or ""),
            }, ts=ev["ts"], severity="critical", confidence=1.0))
    return out


def _rule_behavior(ctx: Ctx) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for ev in ctx.since("behavior", 120):
        host = str(ev.get("host") or ev.get("process") or "unknown")
        if _high_risk(ev):
            groups.setdefault(host, []).append(ev)

    def judge(host: str, evs: list[dict]) -> dict | None:
        signals: set[str] = set()
        for ev in evs:
            signals |= _high_risk(ev)
        if len(signals) < 2:
            return None
        if all(os.path.basename(str(ev.get("process") or "")).lower() in _PKG_PROCESSES
               for ev in evs):
            # Paket yang menginstal unit systemd + cron sekaligus bukan malware.
            return None
        ev = evs[0]
        return _det("MALWARE-BEHAV-001", host, {
            "signals": sorted(signals), "process": str(ev.get("process") or ""),
            "host": host, "signal_count": len(signals),
        }, ts=ev["ts"], severity="high" if len(signals) >= 3 else "medium",
            confidence=0.9)

    out = []
    for host, evs in groups.items():
        out.extend(_first_burst(ctx, evs, 120, lambda w, host=host: judge(host, w)))
    return out


def _high_risk(ev: dict) -> set[str]:
    sigs = ev.get("signals") or []
    if isinstance(sigs, str):
        sigs = [sigs]
    return {str(s).lower() for s in sigs} & _HIGH_RISK_SIGNALS


def _base_domain(qname: str) -> str:
    name = str(qname or "").strip().lower().rstrip(".")
    parts = [p for p in name.split(".") if p]
    if len(parts) < 2:
        return name
    return ".".join(parts[-2:])


def _entropy(text: str) -> float:
    import math
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = float(len(text))
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def _interval_cv(ts_list: list[float]) -> tuple[float, float]:
    ts_sorted = sorted(ts_list)
    if len(ts_sorted) < 3:
        return 0.0, 0.0
    gaps = [b - a for a, b in zip(ts_sorted, ts_sorted[1:]) if b >= a]
    if not gaps:
        return 0.0, 0.0
    mean = sum(gaps) / len(gaps)
    if mean <= 0:
        return 0.0, 0.0
    var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
    return mean, (var ** 0.5) / mean


_INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"))


def _is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return True
    return any(addr in net for net in _INTERNAL_NETS if net.version == addr.version)


_DNS_BENIGN_SUFFIX = (".arpa", ".local", ".localhost", ".localdomain", ".home.arpa")


def _rule_dns_c2(ctx: Ctx) -> list[dict]:
    groups: dict[tuple[str, str], list[dict]] = {}
    for ev in ctx.since("dns", 300):
        src = str(ev.get("src_ip") or "").strip()
        qname = str(ev.get("qname") or ev.get("domain") or "").strip().lower().rstrip(".")
        if not qname or not src or ctx.allow.ip_direct_ok(src):
            continue
        if qname.endswith(_DNS_BENIGN_SUFFIX):
            continue
        if ctx.allow.is_bad_domain(qname):
            continue
        groups.setdefault((src, _base_domain(qname)), []).append(ev)

    def judge(src: str, base: str, evs: list[dict]) -> dict | None:
        labels = []
        qtypes = set()
        for ev in evs:
            qname = str(ev.get("qname") or ev.get("domain") or "").strip().lower().rstrip(".")
            labels.extend([p for p in qname.split(".") if p][:-2] or [p for p in qname.split(".") if p])
            qtypes.add(str(ev.get("qtype") or "").upper())
        max_label = max((len(x) for x in labels), default=0)
        max_entropy = max((_entropy(x) for x in labels), default=0.0)
        unique_subs = len({x for x in labels if x})
        mean, cv = _interval_cv([float(e["ts"]) for e in evs])
        span = (max(float(e["ts"]) for e in evs) - min(float(e["ts"]) for e in evs)) if len(evs) > 1 else 0.0

        tunnel = (
            max_label >= 45 and (max_entropy >= 3.4 or qtypes & {"TXT", "NULL"})
        ) or max_label >= 60 or (
            unique_subs >= 12 and max_entropy >= 3.2
        )
        beacon = len(evs) >= 8 and span >= 60 and cv <= 0.35

        if not tunnel and not beacon:
            return None
        kind = "tunnel" if tunnel else "beacon"
        sev = "high" if tunnel or (beacon and cv <= 0.15 and len(evs) >= 20) else "medium"
        return _det("NET-DNS-C2-001", src, {
            "kind": kind, "base_domain": base, "queries": len(evs),
            "window_sec": 300, "interval_mean_sec": round(mean, 2),
            "interval_cv": round(cv, 3), "max_label_len": max_label,
            "max_label_entropy": round(max_entropy, 2),
            "unique_subdomains": unique_subs, "qtypes": sorted(qtypes),
            "src_ip": src,
        }, ts=max(float(e["ts"]) for e in evs), severity=sev,
            confidence=0.95 if tunnel else 0.9)

    out = []
    for (src, base), evs in groups.items():
        out.extend(_first_burst(ctx, evs, 300,
                                lambda w, src=src, base=base: judge(src, base, w),
                                monotone=False))
    return out


_ADMIN_SHARES = {"ADMIN$", "C$", "IPC$", "ADMIN", "C", "IPC"}


def _rule_smb_lateral(ctx: Ctx) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for ev in ctx.since("network", 120):
        src = str(ev.get("src_ip") or "").strip()
        if not src or ctx.allow.ip_direct_ok(src):
            continue
        try:
            port = int(ev.get("dst_port") or 0)
        except (TypeError, ValueError):
            port = 0
        share = str(ev.get("share") or "").strip().upper()
        if port not in (139, 445) and not share:
            continue
        groups.setdefault(src, []).append(ev)

    def judge(src: str, evs: list[dict]) -> dict | None:
        hosts = {str(e.get("dst_ip") or "").strip() for e in evs if str(e.get("dst_ip") or "").strip()}
        shares = {str(e.get("share") or "").strip().upper() for e in evs if str(e.get("share") or "").strip()}
        admin = bool(shares & _ADMIN_SHARES)
        admin_hosts = {str(e.get("dst_ip") or "").strip() for e in evs
                       if str(e.get("share") or "").strip().upper() in _ADMIN_SHARES
                       and str(e.get("dst_ip") or "").strip()}
        fails = sum(1 for e in evs
                    if str(e.get("action") or "").lower() in ("fail", "failed", "failure", "denied", "rejected"))
        trigger = (
            len(hosts) >= 8
            # Dua host ADMIN$ masih wajar untuk tooling backup/admin terjadwal;
            # pola lateral baru jelas saat menyentuh >=3 host.
            or (admin and len(admin_hosts) >= 3)
            or (admin and fails >= 3)
            or (fails >= 6 and len(hosts) >= 3)
        )
        if not trigger:
            return None
        sev = "high" if admin or len(hosts) >= 15 else "medium"
        return _det("NET-LATERAL-001", src, {
            "hosts": len(hosts), "host_sample": sorted(hosts)[:12],
            "admin_shares": sorted(shares & _ADMIN_SHARES), "auth_failures": fails,
            "window_sec": 120, "src_ip": src,
        }, ts=max(float(e["ts"]) for e in evs), severity=sev, confidence=0.9)

    out = []
    for src, evs in groups.items():
        out.extend(_first_burst(ctx, evs, 120, lambda w, src=src: judge(src, w)))
    return out


def _rule_exfil(ctx: Ctx) -> list[dict]:
    groups: dict[tuple[str, str, str], list[dict]] = {}
    dests: dict[tuple[str, str], set[str]] = {}
    for ev in ctx.since("network", 300):
        src = str(ev.get("src_ip") or "").strip()
        dst = str(ev.get("dst_ip") or "").strip()
        if not src or not dst or _bytes(ev, "bytes_out") <= 0:
            continue
        if ctx.allow.ip_direct_ok(src) or ctx.allow.is_bad_ip(dst) or _is_internal(dst):
            continue
        domain = str(ev.get("domain") or "").strip().lower().rstrip(".")
        groups.setdefault((src, dst, domain), []).append(ev)
        dests.setdefault((src, domain), set()).add(dst)

    def judge(src: str, dst: str, domain: str, evs: list[dict]) -> dict | None:
        sent = sum(_bytes(e, "bytes_out") for e in evs)
        recv = sum(_bytes(e, "bytes_in") for e in evs)
        volume = sent >= 50 * 1024 * 1024 or (
            sent >= 10 * 1024 * 1024 and len(evs) >= 5)
        # Upload anomali: keluar jauh lebih besar dari masuk. Backup normal
        # tetap punya ACK/response, rasio 4:1 sudah sangat timpang.
        ratio = sent / float(max(recv, 1))
        if not volume or ratio < 4.0:
            return None
        return _det("NET-EXFIL-001", src, {
            "dst_ip": dst, "domain": domain, "bytes_out": sent,
            "bytes_in": recv, "ratio": round(ratio, 2),
            "connections": len(evs), "new_domain": bool(domain),
            "services": sorted({str(e.get("service"))[:24] for e in evs if e.get("service")}),
            "window_sec": 300, "src_ip": src,
        }, ts=max(float(e["ts"]) for e in evs), severity="high", confidence=0.85)

    out = []
    for (src, dst, domain), evs in groups.items():
        # Domain baru: satu-satunya kemunculan domain itu untuk src di jendela
        # ini. Upload rutin ke domain yang sama tidak memicu alert berulang.
        if domain and len(dests[(src, domain)]) > 1:
            continue
        out.extend(_first_burst(ctx, evs, 300,
                                lambda w, k=(src, dst, domain): judge(*k, w),
                                monotone=False))
    return out


def _bytes(ev: dict, key: str) -> int:
    try:
        return int(ev.get(key) or 0)
    except (TypeError, ValueError):
        return 0


def _rule_ioc(ctx: Ctx) -> list[dict]:
    out = []
    seen = set()
    for ev in ctx.fresh("network", 600) + ctx.fresh("dns", 600):
        src = str(ev.get("src_ip") or "").strip()
        dst = str(ev.get("dst_ip") or "").strip()
        qname = str(ev.get("qname") or ev.get("domain") or "").strip().lower().rstrip(".")
        hit_ip = dst if dst and ctx.allow.is_bad_ip(dst) else ""
        hit_domain = qname if qname and ctx.allow.is_bad_domain(qname) else ""
        if not hit_ip and not hit_domain:
            continue
        key = (hit_ip or hit_domain, src)
        if key in seen:
            continue
        seen.add(key)
        out.append(_det("IOC-MATCH-001", hit_ip or hit_domain, {
            "ioc": hit_ip or hit_domain,
            "ioc_type": "ip" if hit_ip else "domain",
            "src_ip": src, "host": str(ev.get("host") or ""),
        }, ts=float(ev["ts"]), severity="high", confidence=0.98))
    return out


def mitre_matrix() -> dict:
    tactics = [{"tactic_id": tid, "tactic": name, "techniques": [], "rules": []}
               for tid, name in TACTICS]
    index = {t["tactic_id"]: t for t in tactics}
    rules = []
    for rule_id, meta in RULES.items():
        entries = MITRE.get(rule_id, [])
        rules.append({
            "rule_id": rule_id,
            "name": meta["name"],
            "category": meta["category"],
            "severity": meta["severity"],
            "mitre": [{"tactic_id": t[0], "tactic": t[1],
                       "technique_id": t[2], "technique": t[3]} for t in entries],
        })
        for tid, _name, tech_id, tech_name in entries:
            slot = index.get(tid)
            if not slot:
                continue
            if rule_id not in slot["rules"]:
                slot["rules"].append(rule_id)
            tech = {"technique_id": tech_id, "technique": tech_name, "rules": [rule_id]}
            existing = next((x for x in slot["techniques"] if x["technique_id"] == tech_id), None)
            if existing:
                if rule_id not in existing["rules"]:
                    existing["rules"].append(rule_id)
            else:
                slot["techniques"].append(tech)
    covered = [t for t in tactics if t["rules"]]
    techniques = {(t["tactic_id"], x["technique_id"]) for t in covered for x in t["techniques"]}
    return {
        "tactics": tactics,
        "rules": rules,
        "coverage": {
            "tactics_covered": len(covered),
            "tactics_total": len(TACTICS),
            "techniques_covered": len(techniques),
            "rules": len(RULES),
        },
    }


def _rule_ueba(ctx: Ctx) -> list[dict]:
    out = []
    for ev in ctx.fresh("ueba", 900):
        try:
            score = float(ev.get("risk_score") or 0)
        except (TypeError, ValueError):
            score = 0.0
        if score < 70:
            continue
        user = str(ev.get("user") or "").strip()
        if not user:
            continue
        out.append(_det("UEBA-ANOMALY-001", user, {
            "user": user, "risk_score": round(score, 1),
            "reasons": ev.get("detail") or "", "src_ip": ev.get("src_ip") or "",
            "hour": ev.get("action") or "",
        }, ts=float(ev["ts"]), severity="high" if score >= 85 else "medium",
            confidence=0.85))
    return out


def _rule_ot(ctx: Ctx) -> list[dict]:
    writes = {5, 6, 15, 16}
    out = []
    for ev in ctx.fresh("ot", 300):
        try:
            fn = int(ev.get("function_code") or -1)
        except (TypeError, ValueError):
            continue
        authorized = str(ev.get("authorized") or "").strip().lower()
        if fn not in writes or authorized not in ("false", "0", "no"):
            continue
        entity = str(ev.get("dst_ip") or ev.get("unit_id") or "ot")
        out.append(_det("OT-ANOMALY-001", entity, {
            "protocol": ev.get("ot_protocol") or ev.get("proto") or "modbus",
            "unit_id": ev.get("unit_id"), "function_code": fn,
            "register": ev.get("register"), "src_ip": ev.get("src_ip") or "",
            "dst_ip": ev.get("dst_ip") or "",
        }, ts=float(ev["ts"]), severity="high", confidence=0.9))
    return out


def _dlp_sig(ev: dict) -> dict:
    s = ev.get("signals")
    return s if isinstance(s, dict) else {}


def _dlp_tuning(ctx: "Ctx | None" = None) -> dict:
    """DLP tuning, read once per evaluate() call (L4) instead of once per rule."""
    if ctx is not None and ctx.cache.get("dlp_tuning") is not None:
        return ctx.cache["dlp_tuning"]
    try:
        from . import dlp
        out = dlp.tuning()
    except Exception:
        out = {"email_risk_min": 75, "email_require_high": 1,
               "web_risk_min": 70, "volume_hits": 3, "volume_window": 600,
               "volume_policies": 2, "dspm_risk_min": 90}
    if ctx is not None:
        ctx.cache["dlp_tuning"] = out
    return out


def _dlp_strong(ev: dict) -> bool:
    """Sinyal kuat: aksi gateway memblokir ATAU eksternal + label sensitif."""
    s = _dlp_sig(ev)
    action = str(ev.get("action") or s.get("action") or "").lower()
    return (action in ("block", "quarantine", "report")
            or (bool(s.get("external")) and bool(s.get("sensitive"))))


def _rule_dlp_email(ctx: Ctx) -> list[dict]:
    tune = _dlp_tuning(ctx)
    out = []
    for ev in ctx.fresh("dlp_email", 3600):
        if not _dlp_strong(ev):
            continue
        try:
            risk = float(ev.get("risk_score") or _dlp_sig(ev).get("risk_score") or 0)
        except (TypeError, ValueError):
            risk = 0.0
        sev = str(ev.get("severity") or "medium").lower()
        if tune.get("email_require_high"):
            if sev not in ("high", "critical") and risk < int(tune.get("email_risk_min", 75)):
                continue
        elif risk < int(tune.get("email_risk_min", 75)):
            continue
        s = _dlp_sig(ev)
        entity = str(s.get("message_id") or ev.get("user") or "email")[:128]
        out.append(_det("DLP-EMAIL-001", entity, {
            "user": ev.get("user") or s.get("sender") or "",
            "sender": s.get("sender") or "",
            "sender_domain": s.get("sender_domain") or "",
            "recipient": s.get("recipient") or "",
            "recipient_domain": s.get("recipient_domain") or "",
            "message_id": s.get("message_id") or "",
            "policy": s.get("policy") or "",
            "data_class": s.get("data_class") or "",
            "action": ev.get("action") or s.get("action") or "",
            "external": bool(s.get("external")),
            "sensitive": bool(s.get("sensitive")),
            "subject": s.get("subject") or "",
            "risk_score": round(risk, 1),
        }, ts=float(ev["ts"]),
            severity="high" if risk >= 85 or sev == "critical" else "medium",
            confidence=0.9))
    return out


def _rule_dlp_web(ctx: Ctx) -> list[dict]:
    tune = _dlp_tuning(ctx)
    out = []
    for ev in ctx.fresh("dlp_web", 3600):
        if not _dlp_strong(ev):
            continue
        s = _dlp_sig(ev)
        try:
            risk = float(ev.get("risk_score") or s.get("risk_score") or 0)
        except (TypeError, ValueError):
            risk = 0.0
        if risk < int(tune.get("web_risk_min", 70)) and not s.get("sensitive"):
            continue
        entity = str(s.get("url_domain") or ev.get("user") or ev.get("path")
                     or "web")[:128]
        out.append(_det("DLP-WEB-001", entity, {
            "user": ev.get("user") or s.get("sender") or "",
            "url": s.get("url") or ev.get("path") or "",
            "url_domain": s.get("url_domain") or ev.get("domain") or "",
            "policy": s.get("policy") or "",
            "data_class": s.get("data_class") or "",
            "action": ev.get("action") or s.get("action") or "",
            "external": bool(s.get("external")),
            "sensitive": bool(s.get("sensitive")),
            "bytes": s.get("bytes") or ev.get("bytes_out") or 0,
            "risk_score": round(risk, 1),
        }, ts=float(ev["ts"]),
            severity="high" if risk >= 85 else "medium",
            confidence=0.88))
    return out


_AGENT_VERDICT = ("agent_risk_score", "agent_risk_breakdown", "agent_recommended_action",
                  "agent_risk_reasons", "agent_incident_id")


def _agent_verdict(s: dict) -> dict:
    """CAKRA-34: the agent's own verdict, copied to the alert for display only."""
    return {k: s[k] for k in _AGENT_VERDICT if s.get(k) not in (None, "", [], {})}


def _rule_dlp_endpoint(ctx: Ctx) -> list[dict]:
    tune = _dlp_tuning(ctx)
    out = []
    for ev in ctx.fresh("dlp_endpoint", 3600):
        s = _dlp_sig(ev)
        if s.get("malware_verdict"):
            continue   # CAKRA-79: judged by _rule_dlp_malware
        if s.get("policy") == TAMPER_POLICY:
            continue   # CAKRA-66: judged by _rule_dlp_tamper
        action = str(ev.get("action") or s.get("action") or "").lower()
        dest = str(s.get("destination_type") or "local").lower()
        try:
            conf = float(s.get("confidence") or 0)
        except (TypeError, ValueError):
            conf = 0.0
        validators = s.get("validators") or []
        playbook_id = s.get("playbook_id") or 0
        strong = (action in ("block", "quarantine", "encrypt")
                  or bool(playbook_id)
                  or (dest in ("removable", "network", "cloud", "print", "clipboard", "local",
                               "chatapp")
                      and (bool(validators) or bool(s.get("sensitive")))))
        if not strong:
            continue
        try:
            risk = float(ev.get("risk_score") or s.get("risk_score") or 0)
        except (TypeError, ValueError):
            risk = 0.0
        if risk < int(tune.get("endpoint_risk_min", 80)) and not playbook_id and not (
                action in ("block", "quarantine", "encrypt") and conf >= 0.95):
            continue
        entity = str(s.get("host") or ev.get("host") or ev.get("user")
                     or "endpoint")[:128]
        out.append(_det("DLP-ENDPOINT-001", entity, {
            "user": ev.get("user") or s.get("sender") or "",
            "host": s.get("host") or ev.get("host") or "",
            "destination": s.get("destination") or ev.get("path") or "",
            "destination_type": dest,
            "external": bool(s.get("external")),
            "path": s.get("path") or ev.get("path") or "",
            "policy": s.get("policy") or "",
            "data_class": s.get("data_class") or "",
            "action": ev.get("action") or s.get("action") or "",
            "validators": validators,
            "confidence": round(conf, 3),
            "match_count": s.get("match_count") or 0,
            "playbook_id": playbook_id,
            "playbook_name": s.get("playbook_name") or "",
            "playbook_version": s.get("playbook_version") or "",
            "playbook_rule": s.get("playbook_rule") or "",
            "risk_score": round(risk, 1),
            **_agent_verdict(s),
        }, ts=float(ev["ts"]),
            severity="high" if (risk >= 90 or action in ("block", "quarantine", "encrypt"))
            else "medium",
            confidence=min(0.99, max(0.8, conf or 0.85))))
    return out


def _rule_dlp_malware(ctx: Ctx) -> list[dict]:
    """CAKRA-79: one alert per malware event of an agent (malicious or suspicious).
    The entity names the PC and the file, so two files on one PC are two alerts."""
    out = []
    for ev in ctx.fresh("dlp_endpoint", 3600):
        s = _dlp_sig(ev)
        verdict = s.get("malware_verdict")
        if verdict not in ("malicious", "suspicious"):
            continue
        host = str(s.get("host") or ev.get("host") or "endpoint")
        name = str(s.get("malware_file") or ev.get("path") or "file")
        sev = s.get("malware_severity") if s.get("malware_severity") in (
            "critical", "high", "medium", "low") else "high"
        try:
            conf = float(s.get("malware_confidence") or 0)
        except (TypeError, ValueError):
            conf = 0.0
        out.append(_det("DLP-MALWARE-001", "%s · %s" % (host, name[:80]), {
            "user": ev.get("user") or "", "host": host, "path": s.get("path") or ev.get("path") or "",
            "file": name, "sha256": s.get("malware_sha256") or "", "verdict": verdict,
            "reasons": s.get("malware_reasons") or [], "detectors": s.get("malware_detectors") or [],
            "origin": s.get("malware_origin") or "", "device": s.get("malware_device") or "",
            "quarantined": bool(s.get("malware_quarantined")),
            "quarantine_error": s.get("malware_quarantine_error") or "",
            "fail_closed": bool(s.get("malware_fail_closed")),
            # CAKRA-83: which detector raised it (yara, macro, amsi, hash, ...)
            "fired": s.get("malware_fired") or [d.split(":", 1)[0] for d in (
                s.get("malware_detectors") or []) if d.endswith((":malicious", ":suspicious"))],
            "source_url": s.get("malware_source_url") or "",
            "action": ev.get("action") or s.get("action") or "",
        }, ts=float(ev["ts"]), severity=sev if sev in ("critical", "high", "medium") else "medium",
            confidence=min(0.99, max(0.5, conf or 0.8)),
            title=("Malware: %s" % name[:80]) if verdict == "malicious"
            else ("File mencurigakan: %s" % name[:80])))
    return out


TAMPER_POLICY = "agent-uninstall"   # CAKRA-66, see dlp_uninstall._tamper_event


def _rule_dlp_tamper(ctx: Ctx) -> list[dict]:
    """CAKRA-66: a refused uninstall of the agent (wrong, expired or used code)."""
    out = []
    for ev in ctx.fresh("dlp_endpoint", 3600):
        s = _dlp_sig(ev)
        if s.get("policy") != TAMPER_POLICY:
            continue
        host = str(s.get("host") or ev.get("host") or "endpoint")
        out.append(_det("DLP-TAMPER-001", host, {
            "user": ev.get("user") or "", "host": host, "policy": TAMPER_POLICY,
            "path": s.get("path") or ev.get("path") or "",
            "reason": s.get("evidence") or "", "action": ev.get("action") or s.get("action") or "",
        }, ts=float(ev["ts"]), severity="high", confidence=0.95,
            title="Percobaan mencopot agen DLP: %s" % host[:80]))
    return out


def _rule_dlp_volume(ctx: Ctx) -> list[dict]:
    tune = _dlp_tuning(ctx)
    window = min(int(tune.get("volume_window", 600)), MAX_VOLUME_WINDOW)
    if window <= 0:
        return []
    min_hits = int(tune.get("volume_hits", 3))
    min_policies = int(tune.get("volume_policies", 2))
    events_ = (ctx.since("dlp_email", window) + ctx.since("dlp_web", window)
               + ctx.since("dlp_endpoint", window))
    groups: dict[str, list[dict]] = {}
    for ev in events_:
        user = str(ev.get("user") or _dlp_sig(ev).get("sender") or "").strip()
        if user:
            groups.setdefault(user, []).append(ev)
    def judge(user: str, evs: list[dict]) -> dict | None:
        if len(evs) < min_hits:
            return None
        policies = {str(_dlp_sig(e).get("policy") or "") for e in evs}
        policies.discard("")
        sensitive = any(_dlp_sig(e).get("sensitive") for e in evs)
        blocked = sum(1 for e in evs
                      if str(e.get("action") or "").lower() in ("block", "quarantine",
                                                                 "encrypt"))
        if not sensitive and len(policies) < min_policies:
            return None
        total_bytes = sum(int(_dlp_sig(e).get("bytes") or 0) for e in evs)
        return _det("DLP-VOLUME-001", user, {
            "user": user, "hits": len(evs), "blocked": blocked,
            "policies": sorted(policies)[:8], "sensitive": sensitive,
            "channels": sorted({str(e.get("type") or "") for e in evs}),
            "bytes": total_bytes,
            "window_seconds": window,
        }, ts=max(float(e["ts"]) for e in evs),
            severity="high" if len(evs) >= 5 and sensitive else "medium",
            confidence=0.8)

    out = []
    for user, evs in groups.items():
        out.extend(_first_burst(ctx, evs, window, lambda w, user=user: judge(user, w)))
    return out


def _rule_dspm(ctx: Ctx) -> list[dict]:
    tune = _dlp_tuning(ctx)
    out = []
    for ev in ctx.fresh("dspm", 3600):
        try:
            risk = float(ev.get("risk_score") or 0)
        except (TypeError, ValueError):
            risk = 0.0
        if risk < int(tune.get("dspm_risk_min", 90)):
            continue
        s = _dlp_sig(ev)
        entity = str(ev.get("path") or ev.get("detail") or "repo")[:256]
        out.append(_det("DSPM-SECRET-001", entity, {
            "path": ev.get("path") or "",
            "kind": s.get("kind") or "",
            "repo": s.get("repo") or "",
            "line": s.get("line") or 0,
            "confidence": s.get("confidence") or 0,
            "risk_score": round(risk, 1),
            "detail": ev.get("detail") or "",
        }, ts=float(ev["ts"]), severity="high", confidence=0.9))
    return out


_RULE_FNS = {
    "AUTH-BRUTE-001": _rule_bruteforce,
    "WEB-SQLI-001": _rule_sqli,
    "NET-SCAN-001": _rule_portscan,
    "FIM-SENS-001": _rule_fim,
    "ROOTKIT-001": _rule_rootkit,
    "MALWARE-HASH-001": _rule_malware_hash,
    "MALWARE-BEHAV-001": _rule_behavior,
    "NET-DNS-C2-001": _rule_dns_c2,
    "NET-LATERAL-001": _rule_smb_lateral,
    "NET-EXFIL-001": _rule_exfil,
    "IOC-MATCH-001": _rule_ioc,
    "UEBA-ANOMALY-001": _rule_ueba,
    "OT-ANOMALY-001": _rule_ot,
    "DLP-EMAIL-001": _rule_dlp_email,
    "DLP-WEB-001": _rule_dlp_web,
    "DLP-ENDPOINT-001": _rule_dlp_endpoint,
    "DLP-MALWARE-001": _rule_dlp_malware,
    "DLP-TAMPER-001": _rule_dlp_tamper,
    "DLP-VOLUME-001": _rule_dlp_volume,
    "DSPM-SECRET-001": _rule_dspm,
}


def evaluate(events: list[dict], allow: Allow | None = None, now: float | None = None,
             history: list[dict] | None = None, only: set[str] | None = None) -> list[dict]:
    """Jalankan semua rule aktif. Mengembalikan 0..N detection dict (belum dedup).

    `history` (dipakai ingest): `events` hanya batch yang baru datang; rule per-event
    menilai tiap event sekali, rule agregat memakai history + batch."""
    now = time.time() if now is None else float(now)
    ctx = Ctx(events=list(events or []), allow=allow or Allow(), now=now, history=history)
    out: list[dict] = []
    for rule_id, fn in _RULE_FNS.items():
        if rule_id in ctx.allow.disabled_rules or (only and rule_id not in only):
            continue
        try:
            out.extend(fn(ctx))
        except Exception:
            # Rule gagal tidak boleh memblokir rule lain; tidak ada alert palsu.
            continue
    out.sort(key=lambda d: (SEV_ORDER.get(d["severity"], 0), d["ts"]), reverse=True)
    return out
