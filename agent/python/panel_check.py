#!/usr/bin/env python3
"""CAKRA-75: can this PC really talk to the panel?

Used by Install-PythonAgent.ps1 before it changes anything, by
`dlp_agent.py --check-panel`, and by the agent itself to say in its log why a
config pull failed. The request goes through CakraShipper, so TLS, pin, proxy
and token are handled exactly as in the running agent.

    set CAKRA_DLP_TOKEN, then
    python panel_check.py --panel-url https://panel --template dlp_config.json

The token is read from the environment (not visible in the process list) and is
never printed. Output is plain ASCII on stdout. Exit codes: see CODES.

CAKRA-91, mass install: with --enroll the installer trades an enrollment code
(env CAKRA_ENROLL_CODE) for this PC's own tokens before anything is installed:

    python panel_check.py --enroll --panel-url https://panel --template dlp_config.json \
        --key-file <install key file> --out <tokens.json>

The tokens are written to --out (created 0600, JSON) and never printed. The
random install key in --key-file is created once and sent again on a re-run, so
an installer that is run again on the same PC is not refused as a second PC.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse

import agent_policy
import panel_tls
from cakra_shipper import CakraShipper

CODES = {"ok": 0, "config": 10, "network": 11, "tls": 12, "cert": 13,
         "token": 14, "http": 15, "not_panel": 16, "policy_key": 17, "enroll": 18}
CONFIG_PATH = "/api/dlp/agent/config"
ENROLL_PATH = "/api/dlp/agent/enroll"   # CAKRA-91


class Result:
    """kind (key of CODES), one-line message, extra hint lines."""

    def __init__(self, kind, message, hints=(), config=None):
        self.kind, self.message, self.hints = kind, message, list(hints)
        self.config = config or {}

    @property
    def ok(self):
        return self.kind == "ok"

    @property
    def exit_code(self):
        return CODES[self.kind]


def _ascii(text, limit=300):
    """Server/OS text on one printable line (console code pages, log injection)."""
    text = str(text).encode("ascii", "replace").decode("ascii")
    return re.sub(r"[^\x20-\x7e]+", " ", text).strip()[:limit]


def _address(url):
    """(host, port) of the panel, without user info."""
    parts = urllib.parse.urlsplit(url)
    return parts.hostname or "", parts.port or (443 if parts.scheme.lower() == "https" else 80)


def speaks_plain_http(url, timeout=5):
    """Does the https port answer plain http? Sends no token."""
    host, port = _address(url)
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("HEAD", "/")
        resp = conn.getresponse()
        # nginx answers 400 in plain text on a port that does want TLS
        return resp.status != 400
    except Exception:
        return False
    finally:
        conn.close()


def _explain_exception(url, exc, has_pin):
    host, port = _address(url)
    where = "%s port %s" % (_ascii(host), port)
    reason = exc
    while isinstance(reason, urllib.error.URLError) and isinstance(
            getattr(reason, "reason", None), BaseException):
        reason = reason.reason
    detail = "Detail: " + _ascii(reason)
    if isinstance(reason, ssl.SSLCertVerificationError):
        if has_pin:
            return Result("cert", "Sertifikat panel TIDAK COCOK dengan -TlsPin.", [
                "Minta sidik jari SHA-256 sertifikat terbaru ke admin server, lalu ulangi dengan -TlsPin itu.",
                "Bila sertifikat tidak pernah diganti, bisa jadi ada yang menyamar sebagai panel: jangan dilanjutkan.",
                detail])
        return Result("cert", "Sertifikat panel tidak dipercaya PC ini.", [
            "Pakai alamat (nama domain) yang sama dengan di sertifikat, dan cek jam PC.",
            "Bila panel memakai sertifikat self-signed: minta sidik jari SHA-256 ke admin server, "
            "lalu ulangi dengan -TlsPin <64 hex>.", detail])
    if isinstance(reason, socket.gaierror):
        return Result("network", "Nama panel tidak ditemukan (DNS): %s." % _ascii(host),
                      ["Cek ejaan -PanelUrl dan koneksi internet/VPN PC ini.", detail])
    if isinstance(reason, (socket.timeout, TimeoutError)):
        return Result("network", "Panel tidak menjawab (timeout): %s." % where,
                      ["Cek alamat, port, VPN, dan firewall.", detail])
    if isinstance(reason, ConnectionRefusedError):
        return Result("network", "Koneksi ditolak: tidak ada layanan di %s." % where,
                      ["Cek nomor port di -PanelUrl dan pastikan panel menyala.", detail])
    https = url.lower().startswith("https://")
    if https and isinstance(reason, (ssl.SSLError, ConnectionResetError, EOFError)):
        if speaks_plain_http(url):
            return Result("tls", "Port %s di panel ini bukan https (hanya http biasa)." % port, [
                "Pakai alamat https panel. Contoh: port 8080 di panel demo bukan https; "
                "pakai alamat https-nya.", detail])
        return Result("tls", "Koneksi aman (TLS) ke %s gagal." % where, [
            "Kemungkinan port salah, atau port itu bukan https. Pakai alamat https panel.", detail])
    if not https and isinstance(reason, (http.client.HTTPException, ConnectionResetError)):
        return Result("http", "Panel tidak menjawab http di %s." % where,
                      ["Mungkin port ini https: ganti http:// menjadi https://.", detail])
    return Result("network", "Panel tidak bisa dihubungi: %s." % where,
                  ["Cek alamat, port, jaringan, dan firewall.", detail])


def _server_detail(body):
    try:
        data = json.loads(body)
        return _ascii(data.get("detail") or "") if isinstance(data, dict) else ""
    except Exception:
        return ""


def _explain_status(url, status, body):
    said = _server_detail(body)
    hints = ["Pesan panel: " + said] if said else []
    if status == 401:
        return Result("token", "Token DLP salah atau sudah dicabut (HTTP 401).", [
            "Buat token baru di panel: Pengaturan > Koneksi, saluran PC Windows (agen DLP), "
            "lalu ulangi dengan -Token itu."] + hints)
    if status == 403:
        return Result("token", "Token DLP ditolak untuk PC ini (HTTP 403).", hints + [
            "Satu token hanya untuk satu PC dan harus saluran PC Windows (agen DLP). "
            "Buat token baru di Pengaturan > Koneksi."])
    if 300 <= status < 400:
        return Result("http", "Panel mengalihkan ke alamat lain (HTTP %d)." % status, [
            "Isi -PanelUrl dengan alamat akhir yang tampil di browser saat panel dibuka."])
    if status == 404:
        return Result("not_panel", "Alamat ini bukan panel Cakra (HTTP 404).", [
            "Isi -PanelUrl hanya dengan alamat utama, tanpa /login atau halaman lain."])
    if status == 400 and not url.lower().startswith("https://"):
        hints.append("Mungkin port ini https: ganti http:// menjadi https://.")
    if status == 429 or status >= 500:
        hints.append("Panel terjangkau tetapi sedang bermasalah. Coba lagi beberapa menit lagi.")
    return Result("http", "Panel menjawab dengan galat HTTP %d." % status, hints)


def panel_keys(conf):
    """Fingerprints of every policy signing key in a config answer. The key
    itself is hashed; the fingerprint the panel claims is compared as well."""
    found = set()
    sets = conf.get("policy_set") if isinstance(conf.get("policy_set"), dict) else {}
    for pub in (conf.get("policy_pubkey"), conf.get("playbook_pubkey"), sets.get("pubkey")):
        if isinstance(pub, dict) and pub.get("n") and pub.get("e"):
            found.add(agent_policy.key_fingerprint(pub))
    for claimed in (conf.get("policy_key_sha256"), sets.get("key_sha256")):
        if claimed:
            found.add(str(claimed).strip().lower())
    return found


def explain(shipper, ok, status, body):
    """Result for one CakraShipper._request() answer to CONFIG_PATH."""
    url = shipper.panel_url
    if not ok:
        if status:
            return _explain_status(url, status, body)
        exc = getattr(shipper, "last_exception", None) or OSError(body)
        return _explain_exception(url, exc, bool(panel_tls.pin(shipper.cfg)))
    try:
        conf = json.loads(body)
    except Exception:
        conf = None
    if not isinstance(conf, dict) or conf.get("mode") not in ("detect", "prevent"):
        return Result("not_panel", "Alamat ini menjawab, tetapi bukan panel Cakra.",
                      ["Cek -PanelUrl: buka alamat itu di browser, harus muncul halaman login Cakra."])
    return Result("ok", "Panel terhubung dan token DLP diterima.", config=conf)


def check(cfg):
    """One config pull with this config. Never raises, never writes to the PC
    (the shipper gets a throwaway state folder)."""
    try:
        panel_tls.pin(cfg)
        url = str(cfg.get("panel_url") or "")
        if not url.lower().startswith(("http://", "https://")) or not _address(url)[0]:
            raise ValueError("panel_url kosong atau salah")
        if not str(cfg.get("dlp_token") or ""):
            raise ValueError("token DLP kosong")
        warnings = []
        with tempfile.TemporaryDirectory(prefix="cakra-check-") as tmp:
            shipper = CakraShipper({**cfg, "queue_encrypt": False}, tmp, log_fn=warnings.append)
            answer = shipper._request("GET", CONFIG_PATH, timeout=15)
            result = explain(shipper, *answer)
    except Exception as exc:
        return Result("config", "Pengaturan koneksi tidak valid: %s" % _ascii(exc))
    if not result.ok:
        return result
    pin = str(cfg.get("policy_key_sha256") or "").strip().lower()
    if pin:
        keys = panel_keys(result.config)
        if not keys:
            result.hints.append("PERINGATAN: panel belum mengirim kunci kebijakan, jadi "
                                "-PolicyKeyPin belum bisa dicek sekarang.")
        elif keys != {pin}:
            return Result("policy_key", "Kunci kebijakan panel TIDAK COCOK dengan -PolicyKeyPin.", [
                "Salin ulang sidik kunci di panel: Pengaturan > Kebijakan, lalu ulangi.",
                "Dengan pin yang salah, PC menolak semua kebijakan panel, termasuk blokir USB."],
                config=result.config)
        else:
            result.hints.append("Kunci kebijakan cocok dengan -PolicyKeyPin.")
    result.hints += [_ascii(w) for w in warnings if "PERINGATAN" in str(w)]
    return result


def report(result):
    """Print for the installer; returns the exit code."""
    print(("[OK] " if result.ok else "[GAGAL] ") + _ascii(result.message))
    for hint in result.hints:
        print("    " + _ascii(hint))
    return result.exit_code


# ── CAKRA-91: enrollment code -> tokens of this PC ─────────────────────────
_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


def install_key(path):
    """(key, is_new): the random key of this install from `path`, or a new one
    (written with save_key only after the panel accepted it: a refused
    enrollment leaves nothing on the PC)."""
    try:
        with open(path, encoding="ascii") as fh:
            key = fh.read().strip()
        if _KEY_RE.match(key):
            return key, False
    except OSError:
        pass
    return secrets.token_urlsafe(32), True


def save_key(path, key):
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(key)


def _enroll_refused(status, body):
    said = _server_detail(body)
    if status == 404:
        return Result("not_panel", "Panel ini belum mendukung kode pendaftaran (HTTP 404).", [
            "Perbarui panel, atau pasang dengan -Token per PC dari Pengaturan > Koneksi."])
    if status == 429:
        return Result("enroll", "Terlalu banyak percobaan pendaftaran (HTTP 429).", [
            "Tunggu beberapa menit lalu ulangi."] + (["Pesan panel: " + said] if said else []))
    if status in (400, 403, 409):
        return Result("enroll", "Pendaftaran PC ditolak panel (HTTP %d)." % status, [
            "Pesan panel: " + (said or "-"),
            "Cek kode pendaftaran di panel: Pengaturan > Koneksi > Kode pendaftaran."])
    return _explain_status("", status, body)


def enroll(cfg, code, key):
    """Send the enrollment code; (Result, answer dict). Never raises."""
    try:
        panel_tls.pin(cfg)
        url = str(cfg.get("panel_url") or "")
        if not url.lower().startswith(("http://", "https://")) or not _address(url)[0]:
            raise ValueError("panel_url kosong atau salah")
        if not str(code or "").strip():
            raise ValueError("kode pendaftaran kosong (CAKRA_ENROLL_CODE)")
        with tempfile.TemporaryDirectory(prefix="cakra-enroll-") as tmp:
            shipper = CakraShipper({**cfg, "dlp_token": "", "queue_encrypt": False}, tmp,
                                   log_fn=lambda *_: None)
            host = "".join(ch for ch in shipper.host
                           if ch.isascii() and (ch.isalnum() or ch in "._-"))[:64]
            payload = {"code": str(code).strip(), "host": host, "install_key": key,
                       "os": shipper.status_headers().get("X-Cakra-OS", "")}
            ok, status, body = shipper._request("POST", ENROLL_PATH, payload=payload, timeout=20)
            if not ok:
                if status:
                    return _enroll_refused(status, body), {}
                exc = getattr(shipper, "last_exception", None) or OSError(body)
                return _explain_exception(url, exc, bool(panel_tls.pin(cfg))), {}
    except Exception as exc:
        return Result("config", "Pengaturan pendaftaran tidak valid: %s" % _ascii(exc)), {}
    try:
        data = json.loads(body)
    except Exception:
        data = None
    if not isinstance(data, dict) or not str(data.get("dlp_token") or "").startswith("cakra_dlp_"):
        return Result("not_panel", "Alamat ini menjawab, tetapi bukan panel Cakra."), {}
    hints = []
    if data.get("replaced"):
        hints.append("Token lama PC ini dicabut (daftar ulang).")
    if data.get("remote_note"):
        hints.append(_ascii(data["remote_note"]))
    return Result("ok", "PC %s terdaftar di panel (token #%s)." % (
        _ascii(data.get("host")), _ascii(data.get("token_id"))), hints), data


def write_tokens(path, data):
    """Only what the installer writes into its config, 0600."""
    out = {k: data.get(k) or "" for k in ("dlp_token", "remote_token", "remote_agent_id",
                                          "host", "ring")}
    out["token_id"] = data.get("token_id")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(out, fh)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Cek koneksi agent ke panel Cakra")
    parser.add_argument("--panel-url", required=True)
    parser.add_argument("--template", default="", help="dlp_config.json dari folder zip")
    parser.add_argument("--tls-pin", default="")
    parser.add_argument("--policy-key-pin", default="")
    parser.add_argument("--enroll", action="store_true",
                        help="CAKRA-91: daftarkan PC dengan kode pendaftaran (env CAKRA_ENROLL_CODE)")
    parser.add_argument("--key-file", default="", help="file kunci instalasi (--enroll)")
    parser.add_argument("--out", default="", help="file JSON token hasil pendaftaran (--enroll)")
    args = parser.parse_args(argv)
    cfg = {}
    if args.template:
        try:
            with open(args.template, encoding="utf-8-sig") as fh:
                cfg = json.load(fh)
        except Exception as exc:
            return report(Result("config", "Template config tidak terbaca: %s" % _ascii(exc)))
    cfg.update(panel_url=args.panel_url.rstrip("/"), verify_tls=True,
               dlp_token=os.environ.get("CAKRA_DLP_TOKEN", ""),
               tls_pin_sha256=args.tls_pin.lower(),
               policy_key_sha256=args.policy_key_pin.lower())
    if args.enroll:
        if not args.out or not args.key_file:
            return report(Result("config", "--enroll butuh --out dan --key-file."))
        key, is_new = install_key(args.key_file)
        result, data = enroll(cfg, os.environ.get("CAKRA_ENROLL_CODE", ""), key)
        if result.ok:
            try:
                if is_new:
                    save_key(args.key_file, key)
                write_tokens(args.out, data)
            except OSError as exc:
                return report(Result("config", "Token tidak bisa disimpan: %s" % _ascii(exc)))
        return report(result)
    return report(check(cfg))


if __name__ == "__main__":
    sys.exit(main())
