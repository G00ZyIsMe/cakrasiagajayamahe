#!/usr/bin/env python3
"""TLS towards the Cakra panel, shared by the DLP shipper and remote assist.

Config keys (same meaning as in the PowerShell agent):
  verify_tls       default true
  tls_pin_sha256   SHA-256 of the panel certificate (64 hex digits). With a pin
                   exactly that certificate is trusted, also a self-signed one.
  insecure_tls     default false; lab only, switches remote assist checks off
"""
from __future__ import annotations

import hashlib
import hmac
import re
import ssl


def flag(cfg: dict, key: str, default: bool) -> bool:
    value = cfg.get(key, default)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return default if value is None else bool(value)


def pin(cfg: dict) -> str:
    digits = re.sub(r"[\s:-]", "", str(cfg.get("tls_pin_sha256") or "")).lower()
    if digits and not re.fullmatch(r"[0-9a-f]{64}", digits):
        raise ValueError("tls_pin_sha256 harus 64 digit hex (SHA-256 sertifikat panel)")
    return digits


class _PinnedContext(ssl.SSLContext):
    """Checks the certificate right after the handshake, so before the caller
    sends the token."""
    pin = ""

    def wrap_socket(self, *args, **kwargs):
        sock = super().wrap_socket(*args, **kwargs)
        cert = sock.getpeercert(True) or b""
        if not hmac.compare_digest(hashlib.sha256(cert).hexdigest(), self.pin):
            sock.close()
            raise ssl.SSLCertVerificationError("sertifikat panel tidak cocok dengan tls_pin_sha256")
        return sock


def context(cfg: dict, url: str, verify: bool, warn) -> ssl.SSLContext | None:
    """SSL context for `url`, or None for plain http. `warn(text)` is called
    for every setting that lets others on the network read or change traffic."""
    if not url.lower().startswith("https://"):
        warn("PERINGATAN: panel memakai http tanpa enkripsi. Token, screenshot dan data DLP "
             "bisa dibaca dan diubah siapa pun di jaringan. Pakai https.")
        return None
    digits = pin(cfg)
    if digits:
        ctx = _PinnedContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.pin = digits
    elif verify:
        return ssl.create_default_context()
    else:
        warn("PERINGATAN: pemeriksaan sertifikat TLS dimatikan. Orang lain di jaringan bisa "
             "menyamar sebagai panel dan mencuri token. Hanya untuk lab.")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
