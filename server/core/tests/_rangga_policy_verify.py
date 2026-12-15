"""CAKRA-63 test fixture: the signature check of the agent 2.7.0 policy engine,
copied from Rangga's drop of 15 Dec 2026 (cakra-dlp-windows/policy_engine.py
verify_policy_set + canonical_json, cakra_shipper.py rsa_verify_sha256). Only the
verify logic, unchanged, so the server's signed policy set is checked against
exactly what the agent runs. Keep in sync if agent/python/policy_engine.py changes."""
from __future__ import annotations

import base64
import hashlib
import json

_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_verify_sha256(payload: bytes, signature_b64: str, pub: dict) -> bool:
    try:
        n = int.from_bytes(base64.b64decode(pub["n"]), "big")
        e = int.from_bytes(base64.b64decode(pub["e"]), "big")
        sig = int.from_bytes(base64.b64decode(signature_b64), "big")
        if n <= 0 or e <= 0 or sig <= 0:
            return False
        k = (n.bit_length() + 7) // 8
        if sig >= n:
            return False
        em = pow(sig, e, n).to_bytes(k, "big")
        digest = hashlib.sha256(payload).digest()
        pad_len = k - 3 - len(_SHA256_DIGEST_INFO) - len(digest)
        if pad_len < 8:
            return False
        expected = (b"\x00\x01" + b"\xff" * pad_len + b"\x00"
                    + _SHA256_DIGEST_INFO + digest)
        return em == expected
    except Exception:
        return False


def canonical_json(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def verify_policy_set(policy_set: dict, pubkey: dict | None) -> bool:
    if pubkey is None:
        return False
    signature = policy_set.get("signature") or ""
    payload = {"policies": policy_set.get("policies") or [],
               "version": policy_set.get("version")}
    if not signature:
        return False
    return rsa_verify_sha256(canonical_json(payload), signature, pubkey)
