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

import safe_fs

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
    """<path>.cakra, atau <path>-1.cakra bila sudah ada (link juga dihitung ada)."""
    dest = path + SUFFIX
    n = 1
    while os.path.lexists(dest):
        dest = "%s-%d%s" % (path, n, SUFFIX)
        n += 1
    return dest


def _open_source(path, tries=6, wait=0.5):
    """File sumber dibuka sekali lewat safe_fs (CAKRA-85): tanpa mengikuti link,
    hanya file biasa, dengan hak hapus. Windows: file yang sedang dipakai program
    lain dicoba lagi beberapa kali (dulu lewat rename berulang)."""
    sf = None
    for i in range(tries):
        sf = safe_fs.SafeFile(path, write=True, delete=True)
        if getattr(sf, "can_delete", True) or i == tries - 1:
            return sf
        sf.close()
        time.sleep(wait)
    return sf


def encrypt_file(path, key_info, host="", max_bytes=None):
    """Ganti file jelas dengan <path>.cakra di folder yang sama.

    Mengembalikan {"ok", "dest", "detail"}. ok=True hanya bila kontainer sudah
    tertulis, terbaca ulang, DAN salinan jelas sudah terhapus. Bila salinan jelas
    tidak bisa dihapus, kontainer dihapus lagi (tidak ada dua salinan) dan ok=False.

    CAKRA-85 (CAKRA-82 N2): agent berjalan sebagai root / SYSTEM. Semua langkah
    lewat handle: file sumber dibuka tanpa mengikuti link (symlink / junction /
    file khusus -> ditolak), kontainer ditulis ke nama acak yang dibuat baru
    (O_EXCL) di folder yang sama lalu diberi nama akhir tanpa menimpa apa pun,
    dan salinan jelas dihapus lalu ditimpa nol lewat handle yang sudah dicek.
    """
    try:
        check_key_info(key_info)
    except EncryptError as e:
        return {"ok": False, "dest": "", "detail": "enkripsi gagal: %s" % e}
    try:
        sf = _open_source(path)
    except (safe_fs.UnsafePath, safe_fs.FileChanged) as e:
        return {"ok": False, "dest": "", "detail": "enkripsi dibatalkan: %s" % e}
    except OSError as e:
        return {"ok": False, "dest": "", "detail": "enkripsi gagal: file tidak terbaca (%s)"
                % type(e).__name__}
    with sf:
        if max_bytes and sf.size > max_bytes:
            return {"ok": False, "dest": "", "detail": "enkripsi dilewati: file terlalu besar"}
        try:
            data = sf.read_all()
        except OSError as e:
            return {"ok": False, "dest": "", "detail": "enkripsi gagal: file tidak terbaca (%s)"
                    % type(e).__name__}
        blob = seal_bytes(data, key_info, name=os.path.basename(path), host=host)
        d = sf.dir
        nf = None
        try:
            final = d.free_name(sf.name, SUFFIX)
            nf = d.create_temp(SUFFIX)
            nf.write(blob)
            nf.fsync()
            if nf.read_back() != blob:
                raise OSError("isi kontainer berbeda setelah ditulis")
            if sf.owner:
                nf.chown(sf.owner["uid"], sf.owner["gid"], sf.owner["mode"])
            dest = nf.commit(final)
        except OSError as e:
            if nf is not None:
                nf.discard()
            return {"ok": False, "dest": "", "detail": "enkripsi gagal saat menulis (%s)"
                    % type(e).__name__}
        try:
            sf.delete(wipe=True)
        except OSError as e:
            _remove_container(d, nf, final)
            return {"ok": False, "dest": "", "detail": "enkripsi dibatalkan: salinan jelas "
                    "tidak bisa dihapus (%s)" % type(e).__name__}
        finally:
            nf.close()
    return {"ok": True, "dest": dest,
            "detail": "dienkripsi -> %s, salinan jelas dihapus" % os.path.basename(dest)}


def _remove_container(d, nf, final):
    """Kontainer yang baru dibuat dihapus lagi (hanya bila nama itu masih file kita)."""
    try:
        if getattr(nf, "fd", None) is not None and hasattr(d, "unlink_if_same"):
            d.unlink_if_same(final, os.fstat(nf.fd))
        else:
            os.remove(os.path.join(d.path, final))
    except OSError:
        pass
