"""Encryption-at-rest helper for remote-assist artifacts and credentials.

Uses PyNaCl SecretBox (XSalsa20-Poly1305) which is already a project dependency.
The key lives outside SQLite in DATA_DIR/remote_store.key with mode 0600.  AAD is
mixed into the plaintext hash so a ciphertext cannot be swapped between session
IDs without detection.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path

from nacl.secret import SecretBox

DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
KEY_PATH = Path(DATA_DIR) / "remote_store.key"
_MAGIC = b"CS1"
_lock = threading.Lock()
_box: SecretBox | None = None
_KEY: bytes | None = None


class SecureStoreError(Exception):
    pass


def _load_key() -> bytes:
    global _box, _KEY
    if _KEY is not None:
        return _KEY
    with _lock:
        if _KEY is not None:
            return _KEY
        os.makedirs(DATA_DIR, exist_ok=True)
        if KEY_PATH.exists():
            key = KEY_PATH.read_bytes()
        else:
            key = os.urandom(SecretBox.KEY_SIZE)
            tmp = KEY_PATH.with_suffix(".tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, key)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, KEY_PATH)
            try:
                os.chmod(KEY_PATH, 0o600)
            except OSError:
                pass
        if len(key) != SecretBox.KEY_SIZE:
            raise SecureStoreError("remote_store.key has invalid length")
        _box = SecretBox(key)
        _KEY = key
        return key


def _aad_digest(aad: bytes) -> bytes:
    return hashlib.sha256(aad or b"").digest()


def seal(data: bytes, aad: bytes = b"") -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    box = SecretBox(_load_key())
    nonce = os.urandom(box.NONCE_SIZE)
    payload = _aad_digest(aad) + bytes(data)
    return _MAGIC + nonce + box.encrypt(payload, nonce).ciphertext


def open_sealed(blob: bytes, aad: bytes = b"") -> bytes:
    if not blob or not blob.startswith(_MAGIC):
        raise SecureStoreError("artifact is not a Cakra sealed blob")
    box = SecretBox(_load_key())
    off = len(_MAGIC)
    nonce = blob[off:off + box.NONCE_SIZE]
    ct = blob[off + box.NONCE_SIZE:]
    if len(nonce) != box.NONCE_SIZE or not ct:
        raise SecureStoreError("artifact header truncated")
    try:
        payload = box.decrypt(ct, nonce)
    except Exception as exc:  # nacl raises CryptoError
        raise SecureStoreError("artifact authentication failed") from exc
    if len(payload) < 32 or payload[:32] != _aad_digest(aad):
        raise SecureStoreError("artifact AAD mismatch")
    return payload[32:]


def seal_json(value, aad: bytes = b"") -> bytes:
    return seal(json.dumps(value, ensure_ascii=False, sort_keys=True).encode(), aad)


def open_json(blob: bytes, aad: bytes = b""):
    return json.loads(open_sealed(blob, aad).decode())


def write_artifact(path: str | Path, data: bytes, aad: bytes = b"") -> dict:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    blob = seal(data, aad)
    tmp = p.with_suffix(p.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, blob)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, p)
    return {"path": str(p), "bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}


def read_artifact(path: str | Path, aad: bytes = b"") -> bytes:
    return open_sealed(Path(path).read_bytes(), aad)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def artifact_name(prefix: str = "snap") -> str:
    return "%s_%d_%s.enc" % (prefix, int(time.time() * 1000), os.urandom(4).hex())
