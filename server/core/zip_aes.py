"""Streaming writer for password-protected zip files (WinZip AES-256, "AE-2").

CAKRA-31: the backup export must open on another machine without the server key.
7-Zip (Windows), WinZip, WinRAR, macOS Keka/The Unarchiver and `7z x` on Linux
read this format; the Windows Explorer zip view does not (it only knows the old,
weak ZipCrypto).  No extra dependency: AES comes from `cryptography`, PBKDF2 and
HMAC from the standard library.

Per entry (spec: https://www.winzip.com/en/support/aes-encryption/):
  key material = PBKDF2-HMAC-SHA1(password, 16-byte salt, 1000 rounds, 66 bytes)
                 -> 32 AES key | 32 HMAC key | 2 password check bytes
  data         = salt | check | AES-256-CTR(deflate(plain)) | HMAC-SHA1(cipher)[:10]
  CTR counter  = little endian, starts at 1
  CRC          = 0 (AE-2: the HMAC protects the data, a CRC would leak it)

The writer streams: an entry is compressed, encrypted and written chunk by chunk,
and only the sizes in its local header are patched afterwards (the file must be
seekable).  Plaintext never touches the disk.  Every entry carries Zip64 sizes,
so single entries and archives above 4 GiB work.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SALT_LEN = 16
PBKDF2_ROUNDS = 1000
MAC_LEN = 10
METHOD_AES = 99
METHOD_DEFLATE = 8
VERSION = 51  # 5.1: AES
FLAGS = 0x0001 | 0x0800  # encrypted, UTF-8 names
_U32 = 0xFFFFFFFF


def _dos_time(ts: float) -> tuple[int, int]:
    t = time.localtime(ts)
    if t.tm_year < 1980:
        t = time.localtime(315532800 + 86400)
    return ((t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec // 2),
            ((t.tm_year - 1980) << 9) | (t.tm_mon << 5) | t.tm_mday)


def derive(password: bytes, salt: bytes) -> tuple[bytes, bytes, bytes]:
    dk = hashlib.pbkdf2_hmac("sha1", password, salt, PBKDF2_ROUNDS, 32 + 32 + 2)
    return dk[:32], dk[32:64], dk[64:66]


class Ctr:
    """AES-CTR with the WinZip little-endian counter (cryptography's CTR mode
    counts big endian, so the key stream is made from ECB blocks)."""

    def __init__(self, key: bytes):
        self._enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        self._n = 1
        self._left = b""

    def xor(self, data: bytes) -> bytes:
        if not data:
            return b""
        ks = self._left
        need = len(data) - len(ks)
        if need > 0:
            nb = (need + 15) // 16
            n = self._n
            ks += self._enc.update(b"".join((n + i).to_bytes(16, "little") for i in range(nb)))
            self._n = n + nb
        size = len(data)
        out = (int.from_bytes(data, "little") ^ int.from_bytes(ks[:size], "little")).to_bytes(
            size, "little")
        self._left = ks[size:]
        return out


class Entry:
    """One file being written; use AesZipWriter.open()."""

    def __init__(self, zw: "AesZipWriter", name: str, mtime: float):
        self.zw, self.name, self.mtime = zw, name, mtime
        self.size = 0
        self.sha256 = hashlib.sha256()
        f = zw.f
        self.offset = f.tell()
        raw_name = name.encode("utf-8")
        t, d = _dos_time(mtime)
        zip64 = struct.pack("<HHQQ", 0x0001, 16, 0, 0)
        aes = struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 3, METHOD_DEFLATE)
        f.write(struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", VERSION, FLAGS, METHOD_AES, t, d,
                            0, _U32, _U32, len(raw_name), len(zip64) + len(aes)))
        f.write(raw_name)
        self._zip64_at = f.tell() + 4
        f.write(zip64 + aes)
        salt = os.urandom(SALT_LEN)
        key, mac_key, check = derive(zw.password, salt)
        f.write(salt + check)
        self._ctr = Ctr(key)
        self._mac = hmac.new(mac_key, digestmod=hashlib.sha1)
        self._z = zlib.compressobj(zw.level, zlib.DEFLATED, -15)
        self.csize = SALT_LEN + 2
        self.closed = False

    def _emit(self, comp: bytes) -> None:
        if comp:
            enc = self._ctr.xor(comp)
            self._mac.update(enc)
            self.zw.f.write(enc)
            self.csize += len(enc)

    def write(self, data: bytes) -> None:
        if not data:
            return
        self.size += len(data)
        self.sha256.update(data)
        self._emit(self._z.compress(data))

    def close(self) -> dict:
        if self.closed:
            raise ValueError("entry already closed")
        self.closed = True
        self._emit(self._z.flush())
        f = self.zw.f
        f.write(self._mac.digest()[:MAC_LEN])
        self.csize += MAC_LEN
        end = f.tell()
        f.seek(self._zip64_at)
        f.write(struct.pack("<QQ", self.size, self.csize))
        f.seek(end)
        info = {"name": self.name, "size": self.size, "csize": self.csize,
                "offset": self.offset, "mtime": self.mtime, "sha256": self.sha256.hexdigest()}
        self.zw._entries.append(info)
        self.zw._open = None
        return info

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.close()


class AesZipWriter:
    """AesZipWriter(open(path, "w+b"), b"password").  One open entry at a time."""

    def __init__(self, fileobj, password: bytes, level: int = 6):
        if not password:
            raise ValueError("password required")
        self.f, self.password, self.level = fileobj, bytes(password), level
        self._entries: list[dict] = []
        self._open: Entry | None = None
        self.closed = False

    def open(self, name: str, mtime: float | None = None) -> Entry:
        if self._open is not None and not self._open.closed:
            raise ValueError("previous entry still open")
        name = name.replace("\\", "/").lstrip("/")
        if not name or ".." in name.split("/"):
            raise ValueError("bad entry name")
        self._open = Entry(self, name, time.time() if mtime is None else mtime)
        return self._open

    def add(self, name: str, data: bytes, mtime: float | None = None) -> dict:
        e = self.open(name, mtime)
        e.write(data)
        return e.close()

    def add_iter(self, name: str, chunks, mtime: float | None = None) -> dict:
        e = self.open(name, mtime)
        for chunk in chunks:
            e.write(chunk)
        return e.close()

    @property
    def entries(self) -> list[dict]:
        return list(self._entries)

    def close(self) -> None:
        if self.closed:
            return
        if self._open is not None and not self._open.closed:
            raise ValueError("entry still open")
        f = self.f
        cd_start = f.tell()
        for e in self._entries:
            raw_name = e["name"].encode("utf-8")
            t, d = _dos_time(e["mtime"])
            z64 = b""
            usize, csize, off = e["size"], e["csize"], e["offset"]
            if usize >= _U32:
                z64 += struct.pack("<Q", usize)
                usize = _U32
            if csize >= _U32:
                z64 += struct.pack("<Q", csize)
                csize = _U32
            if off >= _U32:
                z64 += struct.pack("<Q", off)
                off = _U32
            extra = (struct.pack("<HH", 0x0001, len(z64)) + z64) if z64 else b""
            extra += struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 3, METHOD_DEFLATE)
            f.write(struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", VERSION, VERSION, FLAGS,
                                METHOD_AES, t, d, 0, csize, usize, len(raw_name), len(extra),
                                0, 0, 0, 0, off))
            f.write(raw_name)
            f.write(extra)
        cd_end = f.tell()
        count, cd_size = len(self._entries), cd_end - cd_start
        if count >= 0xFFFF or cd_size >= _U32 or cd_start >= _U32:
            f.write(struct.pack("<4sQHHIIQQQQ", b"PK\x06\x06", 44, VERSION, VERSION, 0, 0,
                                count, count, cd_size, cd_start))
            f.write(struct.pack("<4sIQI", b"PK\x06\x07", 0, cd_end, 1))
            f.write(struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, _U32, _U32, 0))
        else:
            f.write(struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, count, count, cd_size,
                                cd_start, 0))
        f.flush()
        self.closed = True


# ── reading (tests and `tools/cakra_export.py verify`) ─────────────────────
class BadPassword(ValueError):
    pass


def _entries(path: str, password: bytes, chunk: int = 1024 * 1024):
    """(name, chunks) for each entry, streaming; the HMAC is checked after the
    last chunk (ValueError), a wrong password raises BadPassword up front."""
    import zipfile
    with zipfile.ZipFile(path) as z, open(path, "rb") as fh:
        for info in z.infolist():
            fh.seek(info.header_offset)
            head = fh.read(30)
            nlen, xlen = struct.unpack("<HH", head[26:30])
            start = info.header_offset + 30 + nlen + xlen
            fh.seek(start)
            salt, check = fh.read(SALT_LEN), fh.read(2)
            key, mac_key, want = derive(password, salt)
            if not hmac.compare_digest(check, want):
                raise BadPassword("wrong password")

            def chunks(info=info, start=start, key=key, mac_key=mac_key):
                left = info.compress_size - SALT_LEN - 2 - MAC_LEN
                fh.seek(start + SALT_LEN + 2)
                ctr, mac = Ctr(key), hmac.new(mac_key, digestmod=hashlib.sha1)
                z = zlib.decompressobj(-15)
                while left > 0:
                    part = fh.read(min(chunk, left))
                    if not part:
                        raise ValueError("entry %s truncated" % info.filename)
                    left -= len(part)
                    mac.update(part)
                    yield z.decompress(ctr.xor(part))
                yield z.flush()
                if not hmac.compare_digest(mac.digest()[:MAC_LEN], fh.read(MAC_LEN)):
                    raise ValueError("entry %s failed authentication" % info.filename)
            yield info.filename, chunks()


def hash_entries(path: str, password: bytes) -> dict[str, tuple[int, str]]:
    """{name: (size, sha256)} of every entry, without holding a file in memory."""
    out = {}
    for name, chunks in _entries(path, password):
        h, n = hashlib.sha256(), 0
        for part in chunks:
            h.update(part)
            n += len(part)
        out[name] = (n, h.hexdigest())
    return out


def read_entry(path: str, password: bytes, wanted: str) -> bytes:
    for name, chunks in _entries(path, password):
        data = b"".join(chunks)
        if name == wanted:
            return data
    raise KeyError(wanted)


def read_all(path: str, password: bytes) -> dict[str, bytes]:
    """{name: plaintext} of every entry; BadPassword on a wrong password, ValueError
    when an entry fails its HMAC.  Uses the stdlib zip parser for the layout."""
    import zipfile
    out: dict[str, bytes] = {}
    with zipfile.ZipFile(path) as z, open(path, "rb") as fh:
        for info in z.infolist():
            fh.seek(info.header_offset)
            head = fh.read(30)
            nlen, xlen = struct.unpack("<HH", head[26:30])
            fh.seek(info.header_offset + 30 + nlen + xlen)
            blob = fh.read(info.compress_size)
            salt, check = blob[:SALT_LEN], blob[SALT_LEN:SALT_LEN + 2]
            body, mac = blob[SALT_LEN + 2:-MAC_LEN], blob[-MAC_LEN:]
            key, mac_key, want = derive(password, salt)
            if not hmac.compare_digest(check, want):
                raise BadPassword("wrong password")
            if not hmac.compare_digest(hmac.new(mac_key, body, hashlib.sha1).digest()[:MAC_LEN], mac):
                raise ValueError("entry %s failed authentication" % info.filename)
            out[info.filename] = zlib.decompress(Ctr(key).xor(body), -15)
    return out
