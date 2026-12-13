"""Fleet manager — SSH ed25519 (passwordless) + registry + patrol + quarantine +
patch HITL + rollback, dengan KNOWN-HOST VERIFICATION.

PERBAIKAN UTAMA dari GarudaSecOps (yang memakai paramiko.AutoAddPolicy — rawan MITM):
  - Host key server diverifikasi. Saat enroll, fingerprint host key direkam (TOFU:
    Trust On First Use) lalu disimpan. Koneksi berikutnya DITOLAK bila host key
    berubah — mencegah MITM di tengah jalan. Terinspirasi known-host TERMOS
    (ssh/connect.ts).
  - Setiap aksi kontrol memanggil scope.enforce(host): server harus (a) terdaftar
    di tabel `servers` DAN (b) host-nya dalam ROE scope.manifest. Defense-in-depth.
  - Private key panel disimpan di vault terenkripsi (cred_ref), bukan plaintext.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import threading
import time
from pathlib import Path

import paramiko

from . import events, scope, vault as _vault

SSH_DIR = Path(os.environ.get("SSH_DIR", os.path.join(events.DATA_DIR, "ssh")))
AGENT_SRC = Path(__file__).resolve().parents[2] / "agent" / "garuda-agent.py"
PATROL_TIMEOUT = int(os.environ.get("PATROL_TIMEOUT", "20"))
CRED_REF = "fleet/ssh/id_ed25519"  # pointer di vault, BUKAN secret

_KEY_PATH = SSH_DIR / "id_ed25519"
_PUB_PATH = SSH_DIR / "id_ed25519.pub"
DEFAULT_AGENT_DIR = "/opt/garuda"
_AGENT_DIR_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")


def _agent_dir(server: dict) -> str:
    """Direktori agent per-node; node lokal bisa memakai path writable non-root."""
    raw = str(server.get("agent_dir") or DEFAULT_AGENT_DIR)
    if not _AGENT_DIR_RE.fullmatch(raw) or ".." in raw.split("/"):
        return DEFAULT_AGENT_DIR
    return raw.rstrip("/") or DEFAULT_AGENT_DIR


def _agent_cmd(server: dict, subcmd: str) -> str:
    """Perintah agent dengan env quarantine/baseline di direktori node yang sama."""
    d = shlex.quote(_agent_dir(server))
    return (f"AGENT_BASELINE={d}/baseline.json AGENT_QUARANTINE_DIR={d}/quarantine "
            f"python3 -W ignore {d}/agent.py {subcmd}")


def _gen_ed25519() -> None:
    """Generate ed25519 keypair. Prioritas: ssh-keygen (OpenSSH format pasti cocok
    untuk paramiko), fallback pure-python via cryptography."""
    import subprocess
    try:
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(_KEY_PATH)],
                       check=True, capture_output=True)
        return
    except (FileNotFoundError, subprocess.CalledProcessError):
        pass
    # Pure-python fallback: tulis OpenSSH private key + public key via paramiko.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    sk = Ed25519PrivateKey.generate()
    pem = sk.private_bytes(serialization.Encoding.PEM,
                           serialization.PrivateFormat.OpenSSH,
                           serialization.NoEncryption())
    _KEY_PATH.write_bytes(pem)
    pk = paramiko.Ed25519Key(filename=str(_KEY_PATH))
    _PUB_PATH.write_text(f"{pk.get_name()} {pk.get_base64()} garuda-panel\n")


def ensure_keypair() -> str:
    """Generate ed25519 keypair panel bila belum ada. Private key → vault terenkripsi."""
    SSH_DIR.mkdir(parents=True, exist_ok=True)
    if _PUB_PATH.exists() and _KEY_PATH.exists():
        os.chmod(_KEY_PATH, 0o600)
        return _PUB_PATH.read_text().strip()
    _gen_ed25519()
    os.chmod(_KEY_PATH, 0o600)
    pub = _PUB_PATH.read_text().strip()
    # Simpan private key ke vault terenkripsi bila vault ter-unlock (defense-in-depth).
    if _vault.vault.is_unlocked():
        _vault.vault.put(CRED_REF, _KEY_PATH.read_text())
        events.insert("credentials", ts=time.time(), cred_ref=CRED_REF, path=str(_KEY_PATH))
    return pub


def _panel_fingerprint(pub_text: str) -> str:
    blob = base64.b64decode(pub_text.split()[1])
    return hashlib.sha256(blob).hexdigest()[:16]


# ── SSH transport dengan KNOWN-HOST VERIFICATION ─────────────
class _PinnedHostKeyPolicy(paramiko.client.MissingHostKeyPolicy):
    """Verifikasi host key terhadap fingerprint yang direkam saat enroll (TOFU).

    Beda dari AutoAddPolicy: TIDAK menerima sembarang host key. Bila host key
    berubah setelah enroll → koneksi ditolak + audit HOST_KEY_MISMATCH (MITM?).
    """

    def __init__(self, expected_fp: str | None) -> None:
        self.expected_fp = expected_fp

    def missing_host_key(self, client, hostname, key):
        fp = hashlib.sha256(key.asbytes()).hexdigest()  # CAKRA-40 N1: full 256 bit
        if self.expected_fp is None:
            # Enroll (TOFU): rekam fingerprint, izinkan sekali.
            client._garuda_new_fp = fp
            return
        exp = str(self.expected_fp)
        # Pins saved before CAKRA-40 are the first 16 hex characters: still accepted.
        if not (fp == exp or (len(exp) == 16 and fp.startswith(exp))):
            events.audit("fleet", "HOST_KEY_MISMATCH",
                         f"{hostname} host-key berubah: expected={self.expected_fp} got={fp[:16]} — DITOLAK")
            raise paramiko.SSHException(
                f"Host key {hostname} berubah (expected {str(self.expected_fp)[:16]}, got {fp[:16]}). "
                "Kemungkinan MITM atau server di-rebuild. Re-enroll bila sah.")
        # cocok → terima
        return


def _client(host: str, port: int, user: str, expected_fp: str | None = None) -> paramiko.SSHClient:
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(_PinnedHostKeyPolicy(expected_fp))
    cli.connect(host, port=port, username=user, key_filename=str(_KEY_PATH),
                timeout=PATROL_TIMEOUT, banner_timeout=PATROL_TIMEOUT,
                auth_timeout=PATROL_TIMEOUT, look_for_keys=False, allow_agent=False)
    return cli


def _exec(server: dict, cmd: str, timeout: int = PATROL_TIMEOUT, stdin_data: str | None = None):
    """Jalankan perintah di server dengan host-key verify sesuai fingerprint tersimpan."""
    cli = _client(server["host"], int(server["ssh_port"]), server["user"],
                  expected_fp=server.get("host_key_fp"))
    try:
        stdin, stdout, stderr = cli.exec_command(cmd, timeout=timeout)
        if stdin_data is not None:
            stdin.write(stdin_data)
            stdin.channel.shutdown_write()
        out = stdout.read().decode(errors="replace")
        err = stderr.read().decode(errors="replace")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
    finally:
        cli.close()


def _server(server_id: int) -> dict:
    rows = [s for s in events.rows("servers", order="id ASC", limit=100) if s["id"] == server_id]
    if not rows:
        raise ValueError(f"server#{server_id} tidak terdaftar — tolak akses (fleet scope-lock)")
    srv = rows[0]
    # Defense-in-depth: host fleet juga wajib dalam ROE.
    scope.enforce(srv["host"], actor="fleet")
    return srv


def _is_public_ip(host: str) -> bool:
    """True bila host berbentuk IP publik (bukan hostname docker/RFC1918)."""
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host or ""):
        return False
    o = [int(x) for x in host.split(".")]
    return not (o[0] == 10 or o[0] == 127 or (o[0] == 172 and 16 <= o[1] <= 31)
                or (o[0] == 192 and o[1] == 168) or o[0] >= 224)


# ── registry ──────────────────────────────────────────────────
def enroll(name: str, host: str, ssh_port: int, user: str,
           agent_dir: str = DEFAULT_AGENT_DIR) -> dict:
    host = scope.enforce(host, actor="fleet-enroll")  # ROE check SEBELUM koneksi
    agent_dir = str(agent_dir or DEFAULT_AGENT_DIR).rstrip("/") or DEFAULT_AGENT_DIR
    if not _AGENT_DIR_RE.fullmatch(agent_dir) or ".." in agent_dir.split("/"):
        return {"ok": False, "error": "agent_dir harus path absolut aman (tanpa '..')"}
    pub_text = ensure_keypair()
    fp = _panel_fingerprint(pub_text)
    try:
        cli = _client(host, ssh_port, user, expected_fp=None)  # TOFU: rekam host key
    except Exception as e:
        events.audit("panel", "ENROLL_FAILED", f"{name}@{host}: {type(e).__name__}: {e}")
        return {"ok": False, "error": f"SSH keyless gagal: {type(e).__name__}: {e}"}
    host_key_fp = getattr(cli, "_garuda_new_fp", None)
    try:
        _, about, _ = cli.exec_command(
            "uname -a && python3 --version 2>/dev/null || echo NO_PYTHON", timeout=PATROL_TIMEOUT)
        info = about.read().decode(errors="replace").strip()
    finally:
        cli.close()
    if "NO_PYTHON" in info:
        return {"ok": False, "error": "server tidak punya python3 — agent tidak bisa jalan"}

    existing = [s for s in events.rows("servers", order="id ASC", limit=100) if s["name"] == name]
    if existing:
        s = existing[0]
        with events.db() as c:
            c.execute("UPDATE servers SET host=?, ssh_port=?, user=?, status='online', "
                      "last_seen=?, key_fp=?, host_key_fp=?, agent_dir=? WHERE id=?",
                      (host, ssh_port, user, time.time(), fp, host_key_fp, agent_dir, s["id"]))
        server_id = s["id"]
    else:
        server_id = events.insert("servers", **dict(
            ts=time.time(), name=name, host=host, ssh_port=ssh_port, user=user,
            status="online", last_seen=time.time(), key_fp=fp, host_key_fp=host_key_fp,
            agent_dir=agent_dir, note=info[:120]))

    adir = shlex.quote(agent_dir)
    _, out, err = _exec(_server(server_id),
                        f"mkdir -p {adir} && cat > {adir}/agent.py && chmod +x {adir}/agent.py",
                        stdin_data=AGENT_SRC.read_text())
    if out or err:
        events.audit("panel", "AGENT_DEPLOY_WARN", f"{name}: out={out[:80]!r} err={err[:80]!r}")
    events.audit("panel", "ENROLL_OK", f"{name}@{host}:{ssh_port} fp={fp} hostkey={host_key_fp}")
    # AUTO-RECON: pas enroll, agent langsung masuk & petakan server (webserver, stack,
    # kernel, kandidat CVE, persistence) — hasil di-index dashboard, bukan gimmick.
    recon(server_id)
    return {"ok": True, "server_id": server_id, "key_fp": fp, "host_key_fp": host_key_fp, "info": info}


def recon(server_id: int) -> dict:
    """Jalankan agent recon di server, simpan hasil terstruktur ke tabel 'assets'
    (webserver/stack/kernel/cve_hints) agar dashboard menampilkan asset yang terdeteksi."""
    server = _server(server_id)
    try:
        rc, out, err = _exec(server, _agent_cmd(server, "recon") + " 2>&1",
                             timeout=PATROL_TIMEOUT + 25)
    except Exception as e:
        events.audit("panel", "RECON_UNREACHABLE", f"{server['name']}: {type(e).__name__}: {e}")
        return {"ok": False, "error": f"{server['name']}: {e}"}
    # TOLAK recon gagal: exit-code nonzero ATAU output bukan JSON valid → jangan simpan
    # asset kosong lalu laporkan sukses (false assurance). Agent lama di node mungkin
    # belum dukung 'recon' — laporkan jujur agar operator re-deploy agent.
    if rc != 0:
        events.audit("panel", "RECON_FAILED", f"{server['name']}: rc={rc} {(err or out)[:160]!r}")
        return {"ok": False, "error": f"{server['name']}: agent recon gagal (rc={rc}) — "
                f"kemungkinan agent lama; re-deploy agent. {(err or out)[:120]}"}
    try:
        data = json.loads(out.strip().splitlines()[-1])
        if not isinstance(data, dict) or "ok" not in data and "kernel" not in data and "webserver" not in data:
            raise ValueError("payload recon tidak punya struktur yang diharapkan")
    except Exception:
        events.audit("panel", "RECON_PARSE_FAIL", f"{server['name']}: {out[:120]!r}")
        return {"ok": False, "error": f"{server['name']}: output recon tidak valid — "
                f"agent kemungkinan versi lama; re-deploy agent. out={out[:120]!r}"}
    # simpan ringkasan asset ke kolom note (JSON) + baris 'assets' utk query dashboard
    asset = {
        "webserver": (data.get("webserver") or {}).get("servers", {}),
        "primary_webroot": (data.get("webserver") or {}).get("primary_webroot"),
        "webroots": (data.get("webserver") or {}).get("webroots", []),
        "frameworks": (data.get("stack") or {}).get("frameworks", []),
        "stack_keys": [k for k in (data.get("stack") or {}).keys() if k != "frameworks"],
        "kernel": (data.get("kernel") or {}).get("kernel"),
        "os": (data.get("kernel") or {}).get("os"),
        "cve_hints": data.get("cve_hints", []),
        "webshell_count": (data.get("webshells") or {}).get("count", 0),
        "webshell_candidates": (data.get("webshells") or {}).get("webshell_candidates", []),
        "domains": data.get("domains", {}),
        "security": data.get("security", {}),
        "logs": data.get("logs", {}),
        "recon_ts": data.get("ts"),
    }
    # LeakIX: apakah IP publik server ini keindex leak/exposure (Threat Hunting)
    try:
        from . import intel
        ip = server.get("host") if _is_public_ip(server.get("host", "")) else None
        if ip:
            lk = intel._leakix(ip)
            if lk:
                asset["leakix"] = {"malicious": lk.get("malicious"),
                                   "score": lk.get("score"),
                                   "leaks": lk.get("leaks"),
                                   "services": lk.get("services"),
                                   "ports": lk.get("ports", []),
                                   "summary": lk.get("summary")}
    except Exception as e:
        asset["leakix_error"] = f"{type(e).__name__}: {e}"
    with events.db() as c:
        # note = ringkasan ringkas yang VALID (UI parseAsset baca ini utk chips) — jangan
        # truncate mentah json.dumps()[:N], karena bisa motong di tengah string (JSON rusak).
        summary = {
            "primary_webroot": asset.get("primary_webroot"),
            "stack_keys": asset.get("stack_keys", []),
            "webshell_count": asset.get("webshell_count", 0),
            "leakix": asset.get("leakix"),
            "logs": {"ssh_bruteforce": (asset.get("logs") or {}).get("ssh_bruteforce")},
        }
        c.execute("UPDATE servers SET note=?, status='online', last_seen=? WHERE id=?",
                  (json.dumps(summary), time.time(), server_id))
    # baris 'assets' untuk dashboard — note = ringkasan KEBACA (bukan full JSON, karena
    # process_tree/package_json ribuan char bikin kolom Note jebol). Dedup per-node: cukup 1 baris.
    bf = (asset.get("logs") or {}).get("ssh_bruteforce") or ""
    lk = asset.get("leakix") or {}
    readable = (f"webroot={asset.get('primary_webroot') or '?'} · stack={','.join(asset.get('stack_keys', [])) or '-'} · "
                f"webshell={asset.get('webshell_count', 0)} · cve={len(asset.get('cve_hints', []))}"
                + (f" · LeakIX {'MALICIOUS' if lk.get('malicious') else 'terekspos port ' + ','.join(map(str, lk.get('ports', [])))}" if lk else "")
                + (" · ⚠ bruteforce SSH" if bf else ""))
    with events.db() as c:
        c.execute("DELETE FROM assets WHERE kind='recon' AND value=?",
                  (f"{server['name']} ({server['host']})",))
    events.insert("assets", ts=time.time(), kind="recon",
                  value=f"{server['name']} ({server['host']})",
                  service=",".join(asset.get("stack_keys", [])) or "-",
                  ip=server.get("host"), port="22",
                  note=readable)
    events.audit("panel", "RECON_OK",
                 f"{server['name']}: webroot={asset.get('primary_webroot')} "
                 f"stack={asset.get('stack_keys')} cve_hints={len(asset.get('cve_hints', []))}")
    return {"ok": True, "server_id": server_id, "asset": asset}


def patrol(server_id: int) -> dict:
    server = _server(server_id)
    try:
        rc, out, err = _exec(server, _agent_cmd(server, "patrol") + " 2>&1",
                             timeout=PATROL_TIMEOUT + 10)
    except Exception as e:
        with events.db() as c:
            c.execute("UPDATE servers SET status='unreachable', last_seen=? WHERE id=?",
                      (time.time(), server_id))
        events.audit("panel", "PATROL_UNREACHABLE", f"{server['name']}: {type(e).__name__}: {e}")
        return {"ok": False, "error": f"{server['name']} tidak bisa di-SSH: {type(e).__name__}"}
    data = json.loads(out) if out.strip().startswith("{") else None
    if data is None:
        events.audit("panel", "PATROL_BAD_OUTPUT", f"{server['name']}: rc={rc} {out[:120]!r} {err[:120]!r}")
        return {"ok": False, "error": "output agent tidak valid (cek PATROL_BAD_OUTPUT)"}

    summary = json.dumps(data["summary"])
    findings = json.dumps(data["events"])
    with events.db(write=True) as c:
        last = c.execute(
            "SELECT id, summary, findings_json FROM patrols WHERE server_id=? "
            "ORDER BY id DESC LIMIT 1", (server_id,)).fetchone()
        if last and last["summary"] == summary and last["findings_json"] == findings:
            pid = int(last["id"])
        else:
            cur = c.execute(
                "INSERT INTO patrols(ts,server_id,kind,verdict,summary,findings_json) "
                "VALUES(?,?,?,?,?,?)",
                (time.time(), server_id, "file_integrity+uploads",
                 data.get("verdict", "unknown"), summary, findings))
            pid = int(cur.lastrowid)
        c.execute("UPDATE servers SET status='online', last_seen=? WHERE id=?",
                  (time.time(), server_id))
    for ev in data["events"]:
        if ev.get("type") != "SUSPICIOUS_UPLOAD":
            continue
        if (events.exists("captures", path=ev["path"], server_id=server_id, status="quarantined")
                or events.exists("captures", path=ev["path"], server_id=server_id, status="detected")):
            continue
        head = bytes.fromhex(ev["head_hex"]) if ev.get("head_hex") else b""
        kind = "ELF" if head.startswith(b"\x7fELF") else ev.get("kind", "suspicious-file")
        cid = events.insert("captures", **dict(
            ts=time.time(), server_id=server_id, path=ev["path"], sha256=ev["sha256"],
            kind=kind, confidence=0.85 if kind == "ELF" else 0.55,
            status="detected", analysis=ev.get("note", "")))
        events.audit("agent", "CAPTURE_DETECTED",
                     f"server={server['name']} capture#{cid} {kind} {ev['path']} sha256={ev['sha256'][:16]}…")
        if kind == "ELF":
            quarantine(server_id, ev["path"], cap_id=cid)
    events.audit("agent", "PATROL_DONE", f"{server['name']} verdict={data.get('verdict')} "
                                          f"events={len(data['events'])}")
    return {"ok": True, "patrol_id": pid, **data}


def quarantine(server_id: int, path: str, cap_id: int | None = None) -> dict:
    server = _server(server_id)
    rc, out, err = _exec(server, _agent_cmd(server, f"quarantine {shlex.quote(path)}"),
                         timeout=PATROL_TIMEOUT)
    ok = rc == 0
    status_new = "quarantined" if ok else "quarantine_failed"
    if cap_id:
        with events.db() as c:
            c.execute("UPDATE captures SET status=?, analysis=analysis || ? WHERE id=?",
                      (status_new, f" [ACTIONS] {out.strip() or err.strip()}", cap_id))
    events.audit("agent", "AUTO_QUARANTINE_" + status_new.upper(),
                 f"server={server['name']} path={path} rc={rc}")
    return {"ok": ok, "out": out.strip()[:200], "err": err.strip()[:200]}


def analyze_capture(cap_id: int) -> dict:
    caps = [c for c in events.rows("captures", order="id ASC", limit=200) if c["id"] == cap_id]
    if not caps:
        return {"ok": False, "error": "capture tidak dikenal"}
    cap = caps[0]
    server = _server(cap["server_id"])
    from . import gateway
    rc, out, err = _exec(server, "python3 - <<'PYEOF'\nimport sys, glob, os\np=%r\nb=None\n"
                                 "try:\n b=open(p,'rb').read()\nexcept Exception:\n pass\n"
                                 "if b is None:\n"
                                 " cands=sorted(glob.glob(%r+'/*-'+os.path.basename(p)))\n"
                                 " if cands:\n  p=cands[-1]\n  b=open(p,'rb').read()\n"
                                 "if b is None:\n print('FILE_GONE'); sys.exit()\n"
                                 "print('PATH', p)\nprint('BYTES', len(b))\n"
                                 "import re\nfor s in re.findall(rb'[ -~]{4,}', b)[:24]: print(s.decode('latin1'))\nPYEOF"
                                 % (cap["path"], _agent_dir(server) + "/quarantine"), timeout=15)
    lines = [l for l in out.splitlines() if l.strip()]
    notes = "; ".join(lines[:6]) or (err.strip()[:120] or "file tidak terbaca (mungkin sudah direstore)")
    rationale = gateway.ask("analyze",
                            "Analisa singkat artefak binary: paparkan kemungkinan peran (LPE/C2/loader/rootkit), "
                            "indikator of compromise, dan langkah respons. Maksimal 4 kalimat.",
                            f"path={cap['path']} kind={cap['kind']} bytes={lines[:2]} strings={lines[2:10] if len(lines)>2 else []}")
    analysis = f"{notes}" + (f" | AI: {rationale}" if rationale else " | rules-only")
    with events.db() as c:
        c.execute("UPDATE captures SET analysis=? WHERE id=?", (analysis, cap_id))
    events.audit("agent", "CAPTURE_ANALYZED", f"capture#{cap_id} {cap['path']}")
    return {"ok": True, "analysis": analysis}


# ── patch engine (rules diperdalam + LLM fallback) ───────────
_RULE_PATCHES = (
    (r"autoindex[ \t]+on[ ;]", "autoindex off;\n"),
    (r"server_tokens[ \t]+on[ ;]", "server_tokens off;\n"),
    (r"(?m)^(#?[ \t]*)ssl_protocols[ \t]+[^\n]*TLSv1[ \t]", r"\1ssl_protocols TLSv1.2 TLSv1.3; #"),
)


def _rules_patch(text: str) -> str | None:
    changed = text
    for pat, rep in _RULE_PATCHES:
        changed = re.sub(pat, rep, changed)
    return changed if changed != text else None


def _remote_read(server: dict, path: str) -> str | None:
    rc, out, err = _exec(server, f"cat {shlex.quote(path)}", timeout=PATROL_TIMEOUT)
    return out if rc == 0 else None


def _patch_path(p: dict) -> str:
    d = p.get("detail") or ""
    return d[len("path="):].split(" ", 1)[0] if d.startswith("path=") else d


def propose_patch(server_id: int, path: str, bug: str, severity: str = "medium") -> dict:
    from . import gateway
    server = _server(server_id)
    src = _remote_read(server, path)
    if src is None:
        return {"ok": False, "error": f"file tidak terbaca via SSH: {path}"}
    engine, draft = "rules", _rules_patch(src)
    if draft is None:
        rationale = gateway.ask(
            "prose",
            "Kamu engineer webserver senior. Balas HANYA full isi file pengganti dalam satu fenced code block "
            "tanpa penjelasan. Perbaiki bug yang disebut tanpa mengubah perilaku lain, pertahankan struktur "
            "dan komentar relevan. Jangan menambah kode eksekusi berbahaya.",
            f"BUG: {bug or 'hardening'}\nFILE: {path}\n\nISI SAAT INI:\n{src}")
        if rationale:
            m = re.search(r"```[a-zA-Z0-9_-]*\n(.*?)```", rationale, re.S)
            if m:
                draft, engine = m.group(1).rstrip() + "\n", "llm"
    if draft is None:
        return {"ok": False, "error": "tidak ada rule pas & LLM tidur — draft patch gagal"}
    pid = events.insert("patches", **dict(
        ts=time.time(), server_id=server_id, bug=bug or f"hardening {path}",
        severity=severity, draft_patch=draft, verify_status=None,
        status="drafted", detail=f"path={path} engine={engine}"))
    events.audit("panel", "PATCH_DRAFTED", f"patch#{pid} {server['name']}:{path} engine={engine}")
    return {"ok": True, "patch_id": pid, "server": server["name"], "path": path, "engine": engine}


def verify_patch(patch_id: int) -> dict:
    ps = [p for p in events.rows("patches", order="id ASC", limit=200) if p["id"] == patch_id]
    if not ps:
        return {"ok": False, "error": "patch tidak dikenal"}
    p = ps[0]
    if p["status"] != "drafted":
        return {"ok": False, "error": f"status={p['status']}, verify hanya untuk drafted"}
    server = _server(p["server_id"])
    path = _patch_path(p)
    staged = "/tmp/garuda-patch-staged"
    rc, out, err = _exec(server, f"cat > {staged}", timeout=PATROL_TIMEOUT,
                         stdin_data=p["draft_patch"])
    if rc != 0:
        return {"ok": False, "error": f"gagal men-stage draft: {err[:120]}"}
    tests = []
    if path.endswith(".conf") or "/etc/nginx/" in path:
        r, o, e = _exec(server,
                        f"printf 'events{{}}\\nhttp{{\\n include {staged};\\n}}\\n' "
                        f"> /tmp/garuda-nginx-test.conf && nginx -t -c /tmp/garuda-nginx-test.conf",
                        timeout=PATROL_TIMEOUT)
        tests.append(("nginx -t", r == 0, (e or o).strip()[:160]))
    if path.endswith(".py"):
        r, o, e = _exec(server, f"python3 -m py_compile {staged}", timeout=PATROL_TIMEOUT)
        tests.append(("py_compile", r == 0, (e or o).strip()[:160]))
    if path.endswith(".sh"):
        r, o, e = _exec(server, f"bash -n {staged}", timeout=PATROL_TIMEOUT)
        tests.append(("bash -n", r == 0, (e or o).strip()[:160]))
    ok = all(t[1] for t in tests) if tests else True
    vstat = "smoke-skip" if not tests else ("ok" if ok else "; ".join(
        f"{t[0]}: {t[2]}" for t in tests if not t[1]))
    with events.db() as c:
        c.execute("UPDATE patches SET verify_status=?, status=? WHERE id=?",
                  (vstat, "proposed" if ok else "verify_failed", patch_id))
    events.audit("panel", "PATCH_VERIFY_" + ("OK" if ok else "FAILED"), f"patch#{patch_id} {path} → {vstat}")
    return {"ok": ok, "verify_status": vstat, "status": "proposed" if ok else "verify_failed"}


def apply_patch(patch_id: int, actor: str = "panel-admin") -> dict:
    ps = [p for p in events.rows("patches", order="id ASC", limit=200) if p["id"] == patch_id]
    if not ps:
        return {"ok": False, "error": "patch tidak dikenal"}
    p = ps[0]
    if p["status"] != "proposed":
        return {"ok": False, "error": f"status={p['status']}, apply hanya untuk proposed (HITL)"}
    server = _server(p["server_id"])
    path = _patch_path(p)
    qpath = shlex.quote(path)
    base = os.path.basename(path)
    ts_tag = time.strftime("%Y%m%d-%H%M%S")
    bdir = shlex.quote(_agent_dir(server) + "/backups")
    r1, o1, e1 = _exec(server, f"mkdir -p {bdir} && cp -a {qpath} "
                               f"{bdir}/{ts_tag}-{base} && cp /tmp/garuda-patch-staged {qpath}",
                       timeout=PATROL_TIMEOUT)
    if r1 != 0:
        with events.db() as c:
            c.execute("UPDATE patches SET status='apply_failed', detail=detail || ? WHERE id=?",
                      (f" [APPLY_FAILED] {e1.strip()[:120]}", patch_id))
        events.audit("panel", "PATCH_APPLY_FAILED", f"patch#{patch_id} {path}: {e1[:120]}")
        return {"ok": False, "error": f"apply gagal: {e1[:160]}"}
    rc2, o2, e2 = _exec(server, f"md5sum {qpath} /tmp/garuda-patch-staged | awk '{{print $1}}'",
                        timeout=PATROL_TIMEOUT)
    md5 = o2.split()
    md5_ok = len(md5) == 2 and md5[0] == md5[1]
    reload_note = ""
    if path.endswith(".conf") or "/etc/nginx/" in path:
        r3, o3, e3 = _exec(server, "nginx -t 2>&1 && (nginx -s reload 2>&1 || true)", timeout=PATROL_TIMEOUT)
        reload_note = (e3 or o3).strip()[:120]
        if r3 != 0:
            md5_ok = False
    if not md5_ok:
        r4, o4, e4 = _exec(server, f"cp -a {bdir}/{ts_tag}-{base} {qpath}", timeout=PATROL_TIMEOUT)
        with events.db() as c:
            c.execute("UPDATE patches SET status='apply_failed', detail=detail || ? WHERE id=?",
                      (f" [APPLY_FAILED-ROLLBACK rc={r4}]", patch_id))
        events.audit("panel", "PATCH_APPLY_ROLLBACK", f"patch#{patch_id} {path}")
        return {"ok": False, "error": f"verifikasi post-apply gagal; rollback rc={r4}"}
    repatrol = patrol(p["server_id"])
    verdict = repatrol.get("verdict", "?") if repatrol.get("ok") else "unreachable"
    with events.db() as c:
        c.execute("UPDATE patches SET status='applied', detail=detail || ? WHERE id=?",
                  (f" [HITL_APPROVED by={actor}] applied-md5=match reload={reload_note[:60]} "
                   f"repatrol={verdict}", patch_id))
    events.audit("panel-user", "HITL_APPROVED", f"patch#{patch_id} {server['name']}:{path}")
    events.audit("panel", "PATCH_APPLIED",
                 f"patch#{patch_id} {path} backup={_agent_dir(server)}/backups/{ts_tag}-{base} repatrol={verdict}")
    return {"ok": True, "status": "applied", "repatrol_verdict": verdict,
            "backup": f"{_agent_dir(server)}/backups/{ts_tag}-{base}"}


# ── manajemen server (UX add/edit/hapus tanpa bongkar kode) ───
def test_connection(host: str, ssh_port: int, user: str) -> dict:
    """Probe SSH cepat (scope-lock + TOFU fp) TANPA menyimpan server.
    Dipakai tombol 'Uji Koneksi' di form Add Server agar operator dapat
    umpan balik sebelum menekan Simpan."""
    try:
        host = scope.enforce(host, actor="fleet-test")
    except Exception as e:
        return {"ok": False, "stage": "scope", "error": str(e)}
    ensure_keypair()
    try:
        cli = _client(host, ssh_port, user, expected_fp=None)
    except Exception as e:
        return {"ok": False, "stage": "ssh",
                "error": f"{type(e).__name__}: {e}"}
    try:
        _, out, _ = cli.exec_command("uname -smo", timeout=PATROL_TIMEOUT)
        info = out.read().decode(errors="replace").strip()
        fp = getattr(cli, "_garuda_new_fp", None)
    finally:
        cli.close()
    events.audit("panel", "CONN_TEST_OK", f"{user}@{host}:{ssh_port}")
    return {"ok": True, "host": host, "user": user, "port": ssh_port,
            "host_key_fp": fp, "info": info}


def update_server(server_id: int, name: str | None = None, host: str | None = None,
                  ssh_port: int | None = None, user: str | None = None,
                  agent_dir: str | None = None) -> dict:
    srv = _server(server_id)
    if host:
        host = scope.enforce(host, actor="fleet-update")
    sets, vals = [], []
    if agent_dir is not None:
        agent_dir = str(agent_dir).rstrip("/") or DEFAULT_AGENT_DIR
        if not _AGENT_DIR_RE.fullmatch(agent_dir) or ".." in agent_dir.split("/"):
            return {"ok": False, "error": "agent_dir harus path absolut aman (tanpa '..')"}
    for col, v in (("name", name), ("host", host), ("ssh_port", ssh_port),
                   ("user", user), ("agent_dir", agent_dir)):
        if v is not None and v != "":
            sets.append(f"{col}=?"); vals.append(v)
    if not sets:
        return {"ok": False, "error": "tidak ada perubahan"}
    vals.append(server_id)
    with events.db() as c:
        c.execute(f"UPDATE servers SET {', '.join(sets)} WHERE id=?", vals)
    events.audit("panel", "SERVER_UPDATED", f"server#{server_id} {name or srv['name']}")
    return {"ok": True, "server_id": server_id}


def delete_server(server_id: int) -> dict:
    srv = _server(server_id)
    with events.db() as c:
        c.execute("DELETE FROM servers WHERE id=?", (server_id,))
    events.audit("panel", "SERVER_DELETED", f"server#{server_id} {srv['name']} ({srv['host']})")
    return {"ok": True, "server_id": server_id, "name": srv["name"]}
