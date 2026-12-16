#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Key management + at-rest protection for the Cakra DLP agent.

Fernet key material is wrapped with Windows DPAPI (user scope) before it is
written to disk; the OS is what unlocks it, so a copied key file is useless on
another machine or account. On POSIX the key file is created 0600.

This module intentionally has no dependency on the rest of the agent so both
the action handler and the offline queue can share it.
"""
from __future__ import annotations

import os
import sys

try:
    from cryptography.fernet import Fernet, InvalidToken
    HAS_FERNET = True
except Exception:  # pragma: no cover - dependency installed by setup
    Fernet = None  # type: ignore[assignment]
    InvalidToken = Exception  # type: ignore[assignment,misc]
    HAS_FERNET = False

_DPAPI_PREFIX = b"DPAPI1:"
_RAW_PREFIX = b"RAW1:"


def _dpapi(data: bytes, protect: bool) -> bytes | None:
    """CryptProtectData/CryptUnprotectData via ctypes; None when unavailable."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class _Blob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(data, len(data))
        blob_in = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _Blob()
        if protect:
            crypt32.CryptProtectData.argtypes = [
                ctypes.POINTER(_Blob), wintypes.LPCWSTR, ctypes.POINTER(_Blob),
                ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                ctypes.POINTER(_Blob)]
            crypt32.CryptProtectData.restype = wintypes.BOOL
            ok = crypt32.CryptProtectData(
                ctypes.byref(blob_in), "CakraDlpAgentKey", None, None, None, 0,
                ctypes.byref(blob_out))
        else:
            description = wintypes.LPWSTR()
            crypt32.CryptUnprotectData.argtypes = [
                ctypes.POINTER(_Blob), ctypes.POINTER(wintypes.LPWSTR),
                ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
                wintypes.DWORD, ctypes.POINTER(_Blob)]
            crypt32.CryptUnprotectData.restype = wintypes.BOOL
            ok = crypt32.CryptUnprotectData(
                ctypes.byref(blob_in), ctypes.byref(description), None, None,
                None, 0, ctypes.byref(blob_out))
        if not ok:
            return None
        try:
            out = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p
            kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))
            if not protect:
                kernel32.LocalFree(ctypes.cast(description, ctypes.c_void_p))
        return out
    except Exception:
        return None


def dpapi_available() -> bool:
    return os.name == "nt"


def protect_key_bytes(raw: bytes) -> bytes:
    """Wrap key material for storage. DPAPI on Windows, tagged raw elsewhere."""
    if dpapi_available():
        blob = _dpapi(raw, protect=True)
        if blob:
            return _DPAPI_PREFIX + blob
        # DPAPI refused (service account, locked profile): keep the key usable
        # but tagged so the caller can warn about the weaker storage.
        # CAKRA-71: say so; this downgrade used to go unreported.
        print("[crypto] PERINGATAN: DPAPI gagal, kunci antrean disimpan tanpa proteksi "
              "(hanya ACL folder state)")
        return _RAW_PREFIX + raw
    return _RAW_PREFIX + raw


def unprotect_key_bytes(stored: bytes) -> bytes:
    if stored.startswith(_DPAPI_PREFIX):
        blob = _dpapi(stored[len(_DPAPI_PREFIX):], protect=False)
        if not blob:
            raise ValueError("DPAPI unprotect gagal (kunci bukan milik akun ini?)")
        return blob
    if stored.startswith(_RAW_PREFIX):
        return stored[len(_RAW_PREFIX):]
    # Legacy files written before this module carried the bare Fernet key.
    return stored


def _write_private(path: str, data: bytes) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def load_or_create_key(path: str) -> bytes:
    """Return Fernet key bytes, creating a protected key file when absent."""
    if not HAS_FERNET:
        raise RuntimeError("cryptography tidak terpasang")
    if os.path.exists(path):
        with open(path, "rb") as fh:
            stored = fh.read()
        key = unprotect_key_bytes(stored)
        Fernet(key)  # validate; raises on a corrupt or foreign key
        # Upgrade a legacy bare key to the protected-at-rest format.
        if not (stored.startswith(_DPAPI_PREFIX) or stored.startswith(_RAW_PREFIX)):
            _write_private(path, protect_key_bytes(key))
        return key
    key = Fernet.generate_key()
    _write_private(path, protect_key_bytes(key))
    return key


def get_fernet(path: str):
    """Fernet instance bound to the protected key at `path`, or None."""
    if not HAS_FERNET:
        return None
    return Fernet(load_or_create_key(path))


def key_is_dpapi_protected(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(_DPAPI_PREFIX)) == _DPAPI_PREFIX
    except OSError:
        return False
