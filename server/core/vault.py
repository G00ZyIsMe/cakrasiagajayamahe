"""Vault kredensial terenkripsi — porting TERMOS (crypto.ts + vault.ts) ke Python.

Skema (sama persis TERMOS, tapi idiomatic Python):
    master  = Argon2id(passphrase, salt)                 # KDF memori-keras
    encKey  = HKDF-SHA256(master, info="garuda-vault")   # kunci enkripsi
    box     = XChaCha20-Poly1305(encKey, nonce, plaintext, aad)

Yang disimpan ke disk HANYA: {kdf params, salt, nonce, ciphertext}. Passphrase
tidak pernah disimpan. Kredensial fleet (mis. private key SSH) disimpan terenkripsi;
di DB hanya ada `cred_ref` (pointer), bukan secret.

Kenapa bukan plaintext di SQLite (kelemahan lama): DB leak ≠ kredensial bocor.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from nacl.secret import SecretBox  # XSalsa20-Poly1305; XChaCha via pynacl bindings di bawah
from nacl import bindings

DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
VAULT_PATH = Path(DATA_DIR) / "vault.enc"

# Argon2id params (moderate; sama spirit dgn TERMOS: t=3, m=64MiB, p=1)
_ARGON_T = 3
_ARGON_M = 64 * 1024  # KiB
_ARGON_P = 1
_KEY_LEN = 32
_HKDF_INFO = b"garuda-vault"


class VaultError(Exception):
    """Passphrase salah atau data vault rusak/dimanipulasi."""


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


def _hkdf(master: bytes, info: bytes = _HKDF_INFO, length: int = _KEY_LEN) -> bytes:
    """HKDF-SHA256 extract+expand (RFC 5869), stdlib saja."""
    prk = hmac.new(b"\x00" * 32, master, hashlib.sha256).digest()  # extract (salt=0)
    out, t = b"", b""
    counter = 1
    while len(out) < length:  # expand
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def _seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> dict:
    nonce = bindings.randombytes(bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
    ct = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)
    return {"nonce": _b64(nonce), "ct": _b64(ct)}


def _open(key: bytes, box: dict, aad: bytes = b"") -> bytes:
    try:
        return bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            _unb64(box["ct"]), aad, _unb64(box["nonce"]), key
        )
    except Exception as e:
        raise VaultError("Data terenkripsi rusak atau passphrase salah") from e


class Vault:
    """Vault terenkripsi di disk. In-memory hanya pegang kunci saat unlocked."""

    def __init__(self) -> None:
        self._key: bytes | None = None
        self._data: dict[str, str] = {}  # cred_ref -> secret (in-memory saat unlocked)

    # ── lifecycle ─────────────────────────────────────────────
    def is_unlocked(self) -> bool:
        return self._key is not None

    def exists(self) -> bool:
        return VAULT_PATH.exists()

    def unlock(self, passphrase: str) -> None:
        salt = bindings.randombytes(16)
        if self.exists():
            blob = json.loads(VAULT_PATH.read_text(encoding="utf-8"))
            salt = _unb64(blob["kdf"]["salt"])
        master = hash_secret_raw(passphrase.encode(), salt, _ARGON_T, _ARGON_M, _ARGON_P, _KEY_LEN, Type.ID)
        key = _hkdf(master)
        if self.exists():
            blob = json.loads(VAULT_PATH.read_text(encoding="utf-8"))
            payload = _open(key, blob["box"], aad=b"garuda-vault-v1")
            self._data = json.loads(payload.decode())
        else:
            self._data = {}
        self._key = key
        self._persist(salt)

    def lock(self) -> None:
        self._key = None
        self._data = {}

    def _persist(self, salt: bytes | None = None) -> None:
        if self._key is None:
            raise VaultError("vault terkunci")
        if salt is None:
            salt = _unb64(json.loads(VAULT_PATH.read_text())["kdf"]["salt"]) if self.exists() else bindings.randombytes(16)
        box = _seal(self._key, json.dumps(self._data).encode(), aad=b"garuda-vault-v1")
        blob = {
            "v": 1,
            "kdf": {"alg": "argon2id", "salt": _b64(salt), "t": _ARGON_T, "m": _ARGON_M, "p": _ARGON_P},
            "box": box,
            "ts": time.time(),
        }
        tmp = VAULT_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(blob), encoding="utf-8")
        os.replace(tmp, VAULT_PATH)  # atomic

    # ── secret ops ────────────────────────────────────────────
    def put(self, cred_ref: str, secret: str) -> None:
        self._require()
        self._data[cred_ref] = secret
        self._persist()

    def get(self, cred_ref: str) -> str | None:
        self._require()
        return self._data.get(cred_ref)

    def delete(self, cred_ref: str) -> None:
        self._require()
        if cred_ref in self._data:
            del self._data[cred_ref]
            self._persist()

    def _require(self) -> None:
        if self._key is None:
            raise VaultError("vault terkunci — unlock dulu dengan passphrase")


vault = Vault()
