"""CAKRA-81: file encryption key per tenant, and opening `.cakra` files.

When Pengaturan > Kebijakan sends a destination to "Enkripsi", the agent replaces a
sensitive file there with `<name>.cakra` (agent/python/cakra_encrypt.py). Keys:

- One RSA-3072 key pair per tenant, made the first time a policy asks for
  encryption. The agent gets only the public key, inside the signed policy body
  (`encryption`), so a PC can encrypt but never open a file.
- The private key stays on the server, sealed with secure_store (the remote_store.key
  under DATA_DIR) and bound to tenant and key id. It never leaves the server: not in
  an API answer, an event or a log.
- Each file has its own AES-256-GCM data key, wrapped with RSA-OAEP-SHA256 in the
  file header. Opening a file needs the tenant's private key.

An admin opens a file in the panel (POST /api/dlp/encrypt/decrypt, Pengaturan >
Kebijakan > File terenkripsi) or on the server with
    python -m server.core.dlp_encrypt decrypt --tenant <tenant> IN.cakra OUT
Every open, and every refused open, is written to the audit chain.

File layout (the agent writes it, see cakra_encrypt.py):
    MAGIC (9) | header length (4, big endian) | header JSON | AES-GCM ciphertext
The bytes before the ciphertext are the GCM associated data.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import re
import struct
import sys
import threading
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import events, secure_audit, secure_store, tenancy

MAGIC = b"CAKRAENC\x01"
SUFFIX = ".cakra"
ALG = "RSA-OAEP-SHA256+AES-256-GCM"
KEY_BITS = 3072
MAX_HEADER = 16 * 1024
MAX_FILE = 100 * 1024 * 1024 + 64 * 1024   # policy max_file_mb (100) + header
_KID_OK = re.compile(r"^[0-9a-f]{32}$")
_lock = threading.Lock()


class DecryptError(ValueError):
    """The file cannot be opened; the message is shown to the admin (Indonesian)."""


def init_db() -> None:
    with events.db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS dlp_encrypt_keys(
              kid TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
              public_pem TEXT NOT NULL, private_sealed BLOB NOT NULL,
              created_at REAL, created_by TEXT, active INTEGER NOT NULL DEFAULT 1);
            CREATE INDEX IF NOT EXISTS idx_dlp_encrypt_keys_tenant
              ON dlp_encrypt_keys(tenant_id, active);
            """
        )


def key_id(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:32]


def _aad(tenant: str, kid: str) -> bytes:
    return ("dlp-encrypt-key|%s|%s" % (tenant, kid)).encode()


def _active(tenant: str) -> dict | None:
    with events.db() as c:
        r = c.execute("SELECT kid,tenant_id,public_pem,created_at,created_by FROM "
                      "dlp_encrypt_keys WHERE tenant_id=? AND active=1 "
                      "ORDER BY created_at DESC LIMIT 1", (tenant,)).fetchone()
    return dict(r) if r else None


def public_info(tenant: str = "default") -> dict | None:
    """What goes into the signed policy body: no private part, ever."""
    tenant = tenancy.normalize(tenant)
    row = _active(tenant)
    if not row:
        return None
    return {"kid": row["kid"], "alg": ALG, "tenant": tenant,
            "public_key_pem": row["public_pem"]}


def describe(tenant: str = "default") -> dict:
    """For the Settings page: which key, since when, how many older keys."""
    tenant = tenancy.normalize(tenant)
    with events.db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT kid,created_at,created_by,active FROM dlp_encrypt_keys "
            "WHERE tenant_id=? ORDER BY created_at DESC LIMIT 20", (tenant,))]
    active = next((r for r in rows if r["active"]), None)
    return {"ok": True, "tenant": tenant, "alg": ALG, "active": active,
            "keys": len(rows)}


def ensure_key(tenant: str = "default", actor: str = "system") -> dict:
    """The tenant's active key, made now if there is none."""
    tenant = tenancy.normalize(tenant)
    with _lock:
        info = public_info(tenant)
        if info:
            return info
        priv = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
        pub = priv.public_key()
        kid = key_id(pub)
        pem_pub = pub.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        pem_priv = priv.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())
        sealed = secure_store.seal(pem_priv, _aad(tenant, kid))
        with events.db(write=True) as c:
            c.execute("INSERT INTO dlp_encrypt_keys(kid,tenant_id,public_pem,private_sealed,"
                      "created_at,created_by,active) VALUES(?,?,?,?,?,?,1)",
                      (kid, tenant, pem_pub, sealed, time.time(), str(actor)[:64]))
    secure_audit.append(actor, "DLP_ENCRYPT_KEY_CREATED", {"tenant": tenant, "kid": kid,
                                                           "alg": ALG, "bits": KEY_BITS},
                        target="dlp_encrypt_key:%s" % tenant)
    return public_info(tenant)


def _private(tenant: str, kid: str):
    with events.db() as c:
        r = c.execute("SELECT private_sealed FROM dlp_encrypt_keys WHERE tenant_id=? AND kid=?",
                      (tenant, kid)).fetchone()
    if not r:
        return None
    pem = secure_store.open_sealed(bytes(r["private_sealed"]), _aad(tenant, kid))
    return serialization.load_pem_private_key(pem, password=None)


def read_header(blob: bytes) -> tuple[dict, bytes, bytes]:
    """(header, associated data, ciphertext)."""
    if not blob or not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 4:
        raise DecryptError("bukan file .cakra dari Cakra Siaga")
    (n,) = struct.unpack(">I", blob[len(MAGIC):len(MAGIC) + 4])
    end = len(MAGIC) + 4 + n
    if n < 2 or n > MAX_HEADER or len(blob) < end + 16:
        raise DecryptError("file .cakra rusak (header)")
    try:
        header = json.loads(blob[len(MAGIC) + 4:end].decode("utf-8"))
    except Exception:
        raise DecryptError("file .cakra rusak (header)")
    if not isinstance(header, dict) or header.get("v") != 1 or header.get("alg") != ALG \
            or not _KID_OK.match(str(header.get("kid") or "")):
        raise DecryptError("versi file .cakra tidak dikenal")
    return header, blob[:end], blob[end:]


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


HEADER_NOTE = "nama, PC dan waktu menurut isi file (tidak diverifikasi)"


def _safe_name(raw: str) -> str:
    name = re.sub(r"[\x00-\x1f\\/:*?\"<>|]", "_", str(raw or "")).strip(" .")[:200]
    return name or "file-dibuka"


def decrypt(blob: bytes, actor: str, tenant: str = "default", ip: str = "",
            upload_name: str = "") -> tuple[str, bytes, dict]:
    """(original file name, plaintext, header summary). Audited either way. A file
    of another tenant is refused like a file with an unknown key.
    CAKRA-84 (N21): every PC holds the tenant's public key, so anyone can make a
    valid .cakra with any host, name and time. Those header fields are what the
    FILE says, not proven: the audit and the summary mark them as such."""
    tenant = tenancy.normalize(tenant)
    digest = hashlib.sha256(blob or b"").hexdigest()
    base = {"tenant": tenant, "container_sha256": digest, "upload": _safe_name(upload_name),
            "bytes": len(blob or b""), "header": HEADER_NOTE}
    try:
        if len(blob or b"") > MAX_FILE:
            raise DecryptError("file terlalu besar")
        header, aad, ct = read_header(blob)
        kid = header["kid"]
        base.update({"kid": kid, "name": _safe_name(header.get("name")),
                     "host": str(header.get("host") or "")[:64]})
        if str(header.get("tenant") or "") != tenant:
            raise DecryptError("file ini bukan milik tenant ini")
        priv = _private(tenant, kid)
        if priv is None:
            raise DecryptError("kunci file ini tidak ada di panel ini")
        try:
            dk = priv.decrypt(base64.b64decode(header["wk"]), _oaep())
            plain = AESGCM(dk).decrypt(base64.b64decode(header["nonce"]), ct, aad)
        except Exception:
            raise DecryptError("file rusak atau sudah diubah, tidak bisa dibuka")
    except DecryptError as exc:
        secure_audit.append(actor, "DLP_FILE_DECRYPT_FAILED", {**base, "error": str(exc)},
                            target="dlp_encrypt:%s" % tenant, ip=ip)
        raise
    summary = {"name": base["name"], "kid": base["kid"], "host": base["host"],
               "size": len(plain), "encrypted_at": int(header.get("ts") or 0),
               "header_verified": False, "header": HEADER_NOTE}
    secure_audit.append(actor, "DLP_FILE_DECRYPTED", {**base, "size": len(plain),
                                                      "plain_sha256": hashlib.sha256(plain).hexdigest()},
                        target="dlp_encrypt:%s" % tenant, ip=ip)
    return base["name"], plain, summary


# ── admin tool on the server ───────────────────────────────────────────────
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m server.core.dlp_encrypt",
        description="Buka file .cakra dari agent Cakra Siaga (dicatat di audit).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decrypt", help="buka file .cakra")
    d.add_argument("--tenant", default="default")
    d.add_argument("--actor", default="", help="nama admin untuk audit (bawaan: user OS)")
    d.add_argument("input")
    d.add_argument("output", help="file hasil; '-' untuk stdout")
    i = sub.add_parser("info", help="kunci aktif tenant (tanpa kunci privat)")
    i.add_argument("--tenant", default="default")
    args = ap.parse_args(argv)
    init_db()
    if args.cmd == "info":
        print(json.dumps(describe(args.tenant), indent=2))
        return 0
    actor = "cli:%s" % (args.actor or getpass.getuser())
    with open(args.input, "rb") as f:
        blob = f.read(MAX_FILE + 1)
    try:
        name, plain, _ = decrypt(blob, actor, args.tenant, upload_name=args.input)
    except DecryptError as exc:
        print("GAGAL: %s" % exc, file=sys.stderr)
        return 2
    if args.output == "-":
        sys.stdout.buffer.write(plain)
    else:
        with open(args.output, "wb") as f:
            f.write(plain)
        print("OK: %s (%d byte) -> %s" % (name, len(plain), args.output))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
