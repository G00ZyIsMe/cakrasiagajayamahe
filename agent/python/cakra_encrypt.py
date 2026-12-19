#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 ENKRIPSI FILE DARI KEBIJAKAN PANEL (CAKRA-81)
==============================================================================

Kebijakan panel (Pengaturan > Kebijakan) bisa memilih "Enkripsi" untuk tujuan
USB, cloud, folder jaringan, atau folder di PC. File sensitif di tujuan itu
diganti dengan kontainer terenkripsi `<nama>.cakra` dan salinan jelasnya
dihapus.

Kunci:
  - Agent hanya memegang KUNCI PUBLIK tenant (RSA 3072, dikirim di kebijakan
    bertanda tangan). Agent bisa mengenkripsi, tidak bisa membuka file.
  - Kunci privat hanya ada di server panel (tersegel). Admin membuka file
    lewat panel (Pengaturan > Kebijakan > File terenkripsi) atau CLI server
    `python -m server.core.dlp_encrypt decrypt`; setiap pembukaan tercatat di
    audit.
  - Kunci data (AES-256-GCM) dibuat baru untuk setiap file dan hanya disimpan
    terbungkus RSA-OAEP-SHA256 di header file. Tidak ada kunci di event atau log.
  - Kunci lokal lama `encrypted/dlp_secret.key` (mode scan lokal) tidak dipakai
    di sini.

Format `.cakra`:
  MAGIC (9 byte) | panjang header (4 byte, big endian) | header JSON | ciphertext
  header: v, alg, kid, tenant, wk (kunci data terbungkus), nonce, name, size,
          host, ts. Seluruh bagian sebelum ciphertext adalah AAD GCM, jadi header
          tidak bisa diubah tanpa ketahuan.
Server membaca format yang sama di server/core/dlp_encrypt.py.
==============================================================================
"""

import base64
import hashlib
import json
import os
import re
import struct
import time

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_CRYPTO = True
except ImportError:  # pragma: no cover - cryptography ada di requirements
    HAS_CRYPTO = False

MAGIC = b"CAKRAENC\x01"
SUFFIX = ".cakra"
ALG = "RSA-OAEP-SHA256+AES-256-GCM"
MIN_KEY_BITS = 3072
MAX_HEADER = 16 * 1024
_KID_OK = re.compile(r"^[0-9a-f]{32}$")


class EncryptError(Exception):
    """Enkripsi tidak bisa dilakukan; pesan masuk log, tanpa isi kunci."""


def key_id(public_key):
    """32 hex pertama SHA-256 dari SubjectPublicKeyInfo (DER)."""
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:32]


def check_key_info(info):
    """Kunci publik tenant dari kebijakan panel. Mengembalikan dict bersih
    {kid, alg, tenant, public_key_pem}; kunci lemah atau kid salah -> EncryptError."""
    if not HAS_CRYPTO:
        raise EncryptError("cryptography tidak terpasang")
    if not isinstance(info, dict):
        raise EncryptError("kunci enkripsi tidak ada")
    kid = str(info.get("kid") or "")
    pem = info.get("public_key_pem")
    if not _KID_OK.match(kid) or not isinstance(pem, str) or len(pem) > 4096:
        raise EncryptError("kunci enkripsi tidak valid")
    if info.get("alg", ALG) != ALG:
        raise EncryptError("algoritme enkripsi tidak dikenal")
    try:
        pub = serialization.load_pem_public_key(pem.encode("ascii"))
    except Exception:
        raise EncryptError("kunci enkripsi tidak terbaca")
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < MIN_KEY_BITS:
        raise EncryptError("kunci enkripsi terlalu lemah")
    if key_id(pub) != kid:
        raise EncryptError("kid kunci enkripsi tidak cocok")
    return {"kid": kid, "alg": ALG, "tenant": str(info.get("tenant") or ""),
            "public_key_pem": pem}


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def seal_bytes(data, key_info, name="", host=""):
    """Plaintext -> isi file .cakra."""
    info = check_key_info(key_info)
    pub = serialization.load_pem_public_key(info["public_key_pem"].encode("ascii"))
    dk = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    header = {
        "v": 1, "alg": ALG, "kid": info["kid"], "tenant": info["tenant"],
        "wk": base64.b64encode(pub.encrypt(dk, _oaep())).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "name": os.path.basename(str(name or ""))[:255], "size": len(data),
        "host": str(host or "")[:64], "ts": int(time.time()),
    }
    raw = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aad = MAGIC + struct.pack(">I", len(raw)) + raw
    return aad + AESGCM(dk).encrypt(nonce, bytes(data), aad)


def read_header(blob):
    """(header, aad, ciphertext). Bukan file .cakra -> EncryptError."""
    if not blob or not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 4:
        raise EncryptError("bukan file .cakra")
    (n,) = struct.unpack(">I", blob[len(MAGIC):len(MAGIC) + 4])
    if n < 2 or n > MAX_HEADER or len(blob) < len(MAGIC) + 4 + n + 16:
        raise EncryptError("header .cakra rusak")
    end = len(MAGIC) + 4 + n
    try:
        header = json.loads(blob[len(MAGIC) + 4:end].decode("utf-8"))
    except Exception:
        raise EncryptError("header .cakra rusak")
    if not isinstance(header, dict) or header.get("v") != 1 or header.get("alg") != ALG \
            or not _KID_OK.match(str(header.get("kid") or "")):
        raise EncryptError("versi .cakra tidak dikenal")
    return header, blob[:end], blob[end:]


def open_bytes(blob, private_key):
    """Untuk alat admin dan tes: (header, plaintext) dengan kunci privat RSA."""
    header, aad, ct = read_header(blob)
    try:
        dk = private_key.decrypt(base64.b64decode(header["wk"]), _oaep())
        plain = AESGCM(dk).decrypt(base64.b64decode(header["nonce"]), ct, aad)
    except Exception:
        raise EncryptError("file tidak bisa dibuka dengan kunci ini")
    return header, plain


def target_name(path):
    """<path>.cakra, atau <path>-1.cakra bila sudah ada."""
    dest = path + SUFFIX
    n = 1
    while os.path.exists(dest):
        dest = "%s-%d%s" % (path, n, SUFFIX)
        n += 1
    return dest


def _wipe_and_remove(path, tries=6, wait=0.5):
    """Singkirkan salinan jelas. Pertama file diganti nama (butuh hak hapus yang sama
    dengan menghapus); gagal terus (file dipakai) -> OSError dan file asli utuh.
    Sesudah itu isinya ditimpa nol (sebisanya) lalu dihapus; sisa file nol yang
    gagal dihapus tidak berisi data lagi."""
    gone = "%s.%d.cakra-del" % (path, os.getpid())
    last = None
    for _ in range(tries):
        try:
            os.replace(path, gone)
            break
        except FileNotFoundError:
            return
        except OSError as e:
            last = e
            time.sleep(wait)
    else:
        raise last or OSError("file tidak bisa dihapus")
    try:
        size = os.path.getsize(gone)
        with open(gone, "r+b") as f:
            block = b"\0" * min(size, 1024 * 1024)
            left = size
            while left > 0:
                f.write(block[:left])
                left -= len(block)
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    for _ in range(tries):
        try:
            os.remove(gone)
            return
        except FileNotFoundError:
            return
        except OSError:
            time.sleep(wait)


def encrypt_file(path, key_info, host="", max_bytes=None):
    """Ganti file jelas dengan <path>.cakra di folder yang sama.

    Mengembalikan {"ok", "dest", "detail"}. ok=True hanya bila kontainer sudah
    tertulis, terbaca ulang, DAN salinan jelas sudah terhapus. Bila salinan jelas
    tidak bisa dihapus, kontainer dihapus lagi (tidak ada dua salinan) dan ok=False.
    """
    try:
        check_key_info(key_info)
    except EncryptError as e:
        return {"ok": False, "dest": "", "detail": "enkripsi gagal: %s" % e}
    try:
        size = os.path.getsize(path)
        if max_bytes and size > max_bytes:
            return {"ok": False, "dest": "", "detail": "enkripsi dilewati: file terlalu besar"}
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return {"ok": False, "dest": "", "detail": "enkripsi gagal: file tidak terbaca (%s)"
                % type(e).__name__}
    blob = seal_bytes(data, key_info, name=os.path.basename(path), host=host)
    dest = target_name(path)
    tmp = dest + ".tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, dest)
        with open(dest, "rb") as f:
            back = f.read()
        if back != blob:
            raise OSError("isi kontainer berbeda setelah ditulis")
    except OSError as e:
        for p in (tmp, dest):
            try:
                os.remove(p)
            except OSError:
                pass
        return {"ok": False, "dest": "", "detail": "enkripsi gagal saat menulis (%s)"
                % type(e).__name__}
    try:
        _wipe_and_remove(path)
    except OSError as e:
        try:
            os.remove(dest)
        except OSError:
            pass
        return {"ok": False, "dest": "", "detail": "enkripsi dibatalkan: salinan jelas "
                "tidak bisa dihapus (%s)" % type(e).__name__}
    return {"ok": True, "dest": dest,
            "detail": "dienkripsi -> %s, salinan jelas dihapus" % os.path.basename(dest)}
