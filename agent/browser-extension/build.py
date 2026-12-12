#!/usr/bin/env python3
"""Package the Cakra browser extension.

    python3 build.py                      # dist/cakra-browser-<ver>.zip (Web Store / unpacked)
    python3 build.py --key cakra-ext.pem  # also .crx + update.xml for self-hosting
         --codebase https://files.kantor.id/cakra/cakra-browser.crx
    python3 build.py --new-key cakra-ext.pem   # make a signing key once; keep it safe

The .crx needs `cryptography` (in the Cakra server venv). The key decides the
extension ID: the same key for every release, or Chrome sees a different extension.
Never commit the key.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import struct
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = ("manifest.json", "managed_schema.json", "src", "popup", "icons")


def version() -> str:
    with open(os.path.join(HERE, "manifest.json"), encoding="utf-8") as fh:
        return json.load(fh)["version"]


def build_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for item in FILES:
            full = os.path.join(HERE, item)
            paths = [full] if os.path.isfile(full) else sorted(
                os.path.join(d, f) for d, _, fs in os.walk(full) for f in fs)
            for p in paths:
                rel = os.path.relpath(p, HERE).replace(os.sep, "/")
                info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))  # same input, same zip
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                with open(p, "rb") as fh:
                    z.writestr(info, fh.read())
    return buf.getvalue()


# ── CRX3 (Chrome and Edge self-hosted install) ────────────────────────────
def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _field(num: int, data: bytes) -> bytes:  # protobuf length-delimited field
    return _varint((num << 3) | 2) + _varint(len(data)) + data


def _keys(path: str):
    from cryptography.hazmat.primitives import serialization
    with open(path, "rb") as fh:
        key = serialization.load_pem_private_key(fh.read(), password=None)
    pub = key.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    return key, pub


def extension_id(pub_der: bytes) -> str:
    return "".join(chr(ord("a") + int(c, 16)) for c in hashlib.sha256(pub_der).hexdigest()[:32])


def build_crx(zip_bytes: bytes, key_path: str) -> tuple[bytes, str]:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    key, pub = _keys(key_path)
    crx_id = hashlib.sha256(pub).digest()[:16]
    signed_data = _field(1, crx_id)                       # SignedData.crx_id
    message = (b"CRX3 SignedData\x00" + struct.pack("<I", len(signed_data)) + signed_data
               + zip_bytes)
    sig = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    proof = _field(1, pub) + _field(2, sig)              # AsymmetricKeyProof
    header = _field(2, proof) + _field(10000, signed_data)  # sha256_with_rsa, signed_header_data
    crx = b"Cr24" + struct.pack("<II", 3, len(header)) + header + zip_bytes
    return crx, extension_id(pub)


def update_xml(ext_id: str, ver: str, codebase: str) -> str:
    return ("<?xml version='1.0' encoding='UTF-8'?>\n"
            "<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n"
            "  <app appid='%s'>\n"
            "    <updatecheck codebase='%s' version='%s' />\n"
            "  </app>\n"
            "</gupdate>\n" % (ext_id, codebase, ver))


def new_key(path: str) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    if os.path.exists(path):
        sys.exit("%s already exists; not overwritten" % path)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    _, pub = _keys(path)
    print("key written: %s  extension id: %s" % (path, extension_id(pub)))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(HERE, "dist"))
    ap.add_argument("--key", help="PEM private key: also build .crx and update.xml")
    ap.add_argument("--codebase", default="https://GANTI-SERVER/cakra/cakra-browser.crx",
                    help="URL where the .crx will be served (written into update.xml)")
    ap.add_argument("--new-key", metavar="PATH", help="create a signing key and stop")
    a = ap.parse_args()
    if a.new_key:
        new_key(a.new_key)
        return 0
    ver = version()
    os.makedirs(a.out, exist_ok=True)
    data = build_zip()
    zpath = os.path.join(a.out, "cakra-browser-%s.zip" % ver)
    with open(zpath, "wb") as fh:
        fh.write(data)
    print("zip: %s (%d bytes, sha256 %s)" % (zpath, len(data), hashlib.sha256(data).hexdigest()))
    if a.key:
        crx, ext_id = build_crx(data, a.key)
        cpath = os.path.join(a.out, "cakra-browser.crx")
        with open(cpath, "wb") as fh:
            fh.write(crx)
        with open(os.path.join(a.out, "update.xml"), "w", encoding="utf-8") as fh:
            fh.write(update_xml(ext_id, ver, a.codebase))
        print("crx: %s  extension id: %s" % (cpath, ext_id))
        print("update.xml: codebase %s" % a.codebase)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
