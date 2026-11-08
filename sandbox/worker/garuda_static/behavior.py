"""Behavioral inference — from static artifacts, infer what the binary INTENDS to do.

Aggregates signals from strings, imports, syscalls, and embedded artifacts into a
behavioral profile: network / file / process-exec / persistence / evasion / crypto.
Each capability maps to MITRE ATT&CK technique IDs, feeds a deterministic 0-100
risk score, and produces an auto-generated Bahasa Indonesia analyst summary.
This is inference from static evidence, not dynamic observation — labelled as such.
"""
import re
from .limits import AnalysisLimits, DEFAULT

_CAPS = {
    "network_outbound": [rb"socket", rb"connect", rb"WSAConnect", rb"http_request",
                         rb"curl_easy_perform", rb"GET /", rb"POST /", rb"User-Agent"],
    "network_listen": [rb"bind", rb"listen", rb"accept", rb"serv_socket", rb"http.ListenAndServe"],
    "file_write": [rb"fopen", rb"fwrite", rb"open\x00", rb"CreateFile", rb"os.Create", rb"WriteFile"],
    "file_delete": [rb"unlink", rb"remove\x00", rb"DeleteFile", rb"os.Remove", rb"shred"],
    "process_exec": [rb"execve", rb"system\x00", rb"fork", rb"CreateProcess", rb"WinExec",
                     rb"os/exec", rb"popen", rb"/bin/sh", rb"/bin/bash"],
    "persistence": [rb"cron", rb"crontab", rb"systemd", rb"/etc/init.d", rb"CurrentVersion\\Run",
                    rb"systemctl enable", rb"autostart", rb".bashrc", rb"launchd"],
    "privilege_escalation": [rb"setuid", rb"setgid", rb"sudo", rb"chmod 4755", rb"geteuid",
                             rb"SeDebugPrivilege", rb"cap_set"],
    "evasion_antidebug": [rb"ptrace", rb"IsDebuggerPresent", rb"CheckRemoteDebugger",
                          rb"anti.debug", rb"TracerPid", rb"timing"],
    "evasion_sleep": [rb"sleep\x00", rb"usleep", rb"nanosleep", rb"Sleep", rb"time.Sleep"],
    "crypto": [rb"AES_", rb"EVP_", rb"RSA_", rb"chacha20", rb"curve25519", rb"XChaCha",
               rb"bcrypt", rb"scrypt", rb"argon2"],
    "exfiltration": [rb"base64_encode", rb"base64.b64encode", rb"upload", rb"multipart",
                     rb"pastebin", rb"telegram", rb"discord.com/api", rb"webhook"],
    "credential_access": [rb"/etc/passwd", rb"/etc/shadow", rb"SAM", rb"lsass", rb"mimikatz",
                          rb"id_rsa", rb".ssh/", rb"credentials", rb"password"],
    "lateral_movement": [rb"ssh\x00", rb"scp\x00", rb"ssh-keygen", rb"known_hosts",
                         rb"psexec", rb"wmi", rb"winrm"],
}

_SEV = {"evasion_antidebug": "high", "credential_access": "high", "exfiltration": "high",
        "persistence": "high", "privilege_escalation": "high", "lateral_movement": "high",
        "process_exec": "medium", "network_listen": "medium", "network_outbound": "medium",
        "crypto": "low", "file_delete": "medium", "evasion_sleep": "low",
        "file_write": "low"}

_MITRE = {
    "network_outbound": [("T1071.001", "Application Layer Protocol: Web — C2/exfil via HTTP(S)")],
    "network_listen": [("T1071", "Application Layer Protocol — listener C2 inbound"),
                       ("T1571", "Non-Standard Port")],
    "file_write": [("T1105", "Ingress Tool Transfer — menulis payload ke disk")],
    "file_delete": [("T1070.004", "Indicator Removal: File Deletion — anti-forensik")],
    "process_exec": [("T1059.004", "Command and Scripting Interpreter: Unix Shell")],
    "persistence": [("T1053.003", "Scheduled Task/Job: Cron"),
                    ("T1543.002", "Create or Modify System Process: Systemd Service"),
                    ("T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys")],
    "privilege_escalation": [("T1548.001", "Abuse Elevation Control: Setuid/Setgid"),
                             ("T1068", "Exploitation for Privilege Escalation")],
    "evasion_antidebug": [("T1622", "Debugger Evasion"),
                          ("T1497", "Virtualization/Sandbox Evasion")],
    "evasion_sleep": [("T1497.003", "Virtualization/Sandbox Evasion: Time-Based Evasion")],
    "crypto": [("T1027", "Obfuscated Files or Information"),
               ("T1573", "Encrypted Channel")],
    "exfiltration": [("T1041", "Exfiltration Over C2 Channel"),
                     ("T1567", "Exfiltration Over Web Service")],
    "credential_access": [("T1003", "OS Credential Dumping"),
                          ("T1552", "Unsecured Credentials")],
    "lateral_movement": [("T1021.004", "Remote Services: SSH")],
}

_WEIGHT = {"high": 25, "medium": 12, "low": 5}

# multi-capability combos whose co-occurrence is a stronger signal than the sum of
# parts (evasion+C2 = malware, steal+exfil = infostealer, persist+exec = implant)
_COMBO_BONUS = [
    (frozenset({"evasion_antidebug", "network_outbound"}), 15, "evasion+C2: pola malware klasik"),
    (frozenset({"credential_access", "exfiltration"}), 15, "steal+exfil: pola infostealer"),
    (frozenset({"persistence", "process_exec"}), 10, "persistence+exec: pola implant"),
    (frozenset({"network_listen", "process_exec"}), 10, "listen+exec: pola reverse/bind shell"),
]

_ID_DESC = {
    "network_outbound": "membuka koneksi keluar (HTTP/socket) — kandidat C2",
    "network_listen": "membuka listener inbound (bind/listen/accept) — kandidat backdoor",
    "file_write": "menulis file ke disk (drop payload)",
    "file_delete": "menghapus file (anti-forensik / hapus jejak)",
    "process_exec": "mengeksekusi perintah shell (execve/system//bin/sh)",
    "persistence": "memasang persistence (cron/systemd/autostart)",
    "privilege_escalation": "berupaya eskalasi privilege (setuid/sudo)",
    "evasion_antidebug": "anti-debugging (ptrace/TracerPid/timing check)",
    "evasion_sleep": "delay/sleep untuk mengelabui sandbox",
    "crypto": "enkripsi/packing (AES/ChaCha/curve25519)",
    "exfiltration": "eksfiltrasi data (upload/base64/webhook)",
    "credential_access": "mengakses kredensial (/etc/shadow/id_rsa/password)",
    "lateral_movement": "pergerakan lateral via SSH/SCP",
}

_TIER = [(70, "critical"), (40, "high"), (20, "medium"), (0, "low")]


def _tier(score: int) -> str:
    for threshold, name in _TIER:
        if score >= threshold:
            return name
    return "low"


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    caps = {}
    for cap, pats in _CAPS.items():
        hits = [p.decode("utf-8", "replace").strip("\x00")[:40] for p in pats if re.search(p, data)]
        if hits:
            caps[cap] = {"detected": True, "severity": _SEV.get(cap, "low"),
                         "evidence": hits[:8],
                         "mitre": [{"id": tid, "name": tname} for tid, tname in _MITRE.get(cap, [])]}

    detected = set(caps)
    base = sum(_WEIGHT[caps[c]["severity"]] for c in caps)
    combos = [{"bonus": b, "detail": d} for combo, b, d in _COMBO_BONUS if combo <= detected]
    risk_score = min(100, base + sum(c["bonus"] for c in combos))
    tier = _tier(risk_score)

    mitre_all = sorted({tid for cap in caps for tid, _ in _MITRE.get(cap, [])})

    high = [c for c, v in caps.items() if v["severity"] == "high"]
    if not caps:
        summary = "Tidak ada indikasi behavior berbahaya dari analisis statis."
    else:
        descs = [_ID_DESC[c] for c in caps if c in _ID_DESC]
        combo_txt = "; kombinasi mencurigakan: " + ", ".join(c["detail"] for c in combos) if combos else ""
        summary = (f"Sampel menunjukkan {len(caps)} kapabilitas (risk {risk_score}/100, {tier}): "
                   + "; ".join(descs) + combo_txt + ".")

    return {
        "status": "ok", "capabilities": caps,
        "capability_count": len(caps), "high_severity_caps": high,
        "risk_score": risk_score, "risk_tier": tier,
        "combo_bonuses": combos, "mitre_techniques": mitre_all,
        "behavioral_risk": tier,
        "summary_id": summary,
        "note": "static behavioral INFERENCE — what this binary intends, from byte patterns. "
                "Not dynamic observation. Correlate with network_ioc + sandbox detonation for certainty.",
    }
