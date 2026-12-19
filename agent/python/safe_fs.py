#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 OPERASI FILE TANPA MENGIKUTI LINK (CAKRA-85, temuan CAKRA-82 N1/N2/N3/N10)
==============================================================================

Agent berjalan sebagai root (Linux) / SYSTEM (Windows) tetapi memindahkan,
mengenkripsi dan memulihkan file di folder milik pengguna (Documents, Downloads,
USB). Bekerja lewat PATH membuka celah: pengguna menukar folder dengan symlink
(atau junction) di antara dua langkah, dan root lalu menghapus / menimpa file
sistem. Modul ini melakukan semua langkah lewat handle yang sudah diperiksa:

Linux / POSIX
  - folder dibuka komponen demi komponen dengan O_DIRECTORY|O_NOFOLLOW. Symlink
    di tengah path hanya diikuti bila pemiliknya root (mis. /home -> /data/home
    yang dibuat admin); symlink milik pengguna -> UnsafePath.
  - file dibuka relatif ke folder itu dengan O_NOFOLLOW|O_NONBLOCK lalu fstat:
    bukan file biasa (FIFO, socket, device, folder) -> UnsafePath, tanpa
    pernah memblokir.
  - hapus / ganti nama dengan unlinkat / renameat relatif ke folder yang sudah
    dibuka, setelah st_dev/st_ino nama itu dicek sama dengan file yang dibuka.
  - file baru: nama acak, O_CREAT|O_EXCL|O_NOFOLLOW di folder yang sudah dibuka;
    nama akhir lewat link() (tidak menimpa apa pun) atau rename setelah dicek
    kosong (FAT/exFAT tanpa hard link).

Windows
  - file dibuka dengan CreateFileW + FILE_FLAG_OPEN_REPARSE_POINT, share READ
    saja (selama handle terbuka file dan foldernya tidak bisa diganti nama);
    reparse point (symlink, junction) dan folder ditolak; path akhir handle
    (GetFinalPathNameByHandleW) harus sama dengan path yang diminta, kalau beda
    tidak boleh ada komponen reparse point.
  - hapus lewat handle (FileDispositionInfo), ganti nama lewat handle
    (FileRenameInfo, tanpa menimpa), file baru dengan CREATE_NEW.

Pemakaian:
    with SafeFile(path, delete=True) as sf:     # buka + cek
        data = sf.read_all()
        sf.delete()                              # hapus file yang SAMA
    with SafeDir(folder) as d:
        nf = d.create_temp(".cakra")
        nf.write(blob); nf.commit("nama-akhir")  # tidak menimpa
==============================================================================
"""

import errno
import os
import secrets
import stat
import sys

IS_WINDOWS = sys.platform == "win32"
CHUNK = 1024 * 1024
MAX_LINK_HOPS = 40

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_NOCTTY = getattr(os, "O_NOCTTY", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)


class UnsafePath(OSError):
    """Path berisi link / reparse point milik pengguna, atau bukan file biasa."""

    def __init__(self, msg):
        super().__init__(errno.ELOOP, msg)
        self.msg = msg

    def __str__(self):
        return self.msg


class FileChanged(OSError):
    """Nama di folder sudah menunjuk ke file lain dari yang dibuka."""

    def __init__(self, msg="file berubah saat diproses"):
        super().__init__(errno.ESTALE, msg)
        self.msg = msg

    def __str__(self):
        return self.msg


def trusted_link_uids():
    """Pemilik symlink yang boleh diikuti di tengah path: root (dibuat admin),
    plus pengguna yang menjalankan agent sendiri (mode non-root: tidak ada batas
    hak yang bisa dilewati). Tes menggantinya."""
    out = {0}
    if hasattr(os, "geteuid"):
        out.add(os.geteuid())
    return out


def is_regular_fd(fd):
    try:
        return stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        return False


def open_regular(path):
    """Buka file biasa untuk dibaca tanpa pernah memblokir (FIFO ditukar masuk)
    dan tanpa mengikuti symlink di komponen terakhir. Mengembalikan file object
    biner; bukan file biasa -> UnsafePath. Untuk detektor (baca saja)."""
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_NOCTTY | _O_BINARY
    try:
        fd = os.open(path, flags)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise UnsafePath("file adalah symlink")
        raise
    try:
        if not is_regular_fd(fd):
            raise UnsafePath("bukan file biasa")
        _blocking(fd)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _blocking(fd):
    if _O_NONBLOCK:
        try:
            import fcntl
            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, fl & ~_O_NONBLOCK)
        except Exception:  # noqa: BLE001 - file biasa tidak terpengaruh O_NONBLOCK
            pass


def _rand_name(hint):
    hint = "".join(c for c in str(hint or "") if c.isalnum() or c in "._-")[:24]
    return ".cakra-%s%s.tmp" % (secrets.token_hex(8), hint)


# ==============================================================================
# POSIX
# ==============================================================================
def open_dir(path):
    """fd folder `path`, dibuka komponen demi komponen tanpa mengikuti symlink
    milik pengguna (lihat trusted_link_uids)."""
    path = os.path.abspath(path)
    parts = [p for p in path.split("/") if p not in ("", ".")]
    fd = os.open("/", os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    hops = 0
    i = 0
    trusted = trusted_link_uids()
    try:
        while i < len(parts):
            comp = parts[i]
            try:
                nfd = os.open(comp, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                              dir_fd=fd)
            except OSError as e:
                if e.errno not in (errno.ELOOP, errno.ENOTDIR):
                    raise
                st = os.stat(comp, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISLNK(st.st_mode):
                    raise
                if st.st_uid not in trusted:
                    raise UnsafePath("folder %s adalah symlink milik pengguna"
                                     % "/".join([""] + parts[:i + 1]))
                hops += 1
                if hops > MAX_LINK_HOPS:
                    raise OSError(errno.ELOOP, "terlalu banyak symlink")
                target = os.readlink(comp, dir_fd=fd)
                rest = [p for p in target.split("/") if p not in ("", ".")]
                if target.startswith("/"):
                    os.close(fd)
                    fd = os.open("/", os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
                    parts = rest + parts[i + 1:]
                    i = 0
                else:
                    parts = parts[:i] + rest + parts[i + 1:]
                continue
            os.close(fd)
            fd = nfd
            i += 1
        return fd
    except BaseException:
        os.close(fd)
        raise


class _PosixDir:
    def __init__(self, path, dirfd=None):
        self.path = os.path.abspath(path)
        self.fd = open_dir(self.path) if dirfd is None else dirfd

    def lstat(self, name):
        try:
            return os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def exists(self, name):
        return self.lstat(name) is not None

    def free_name(self, base, suffix):
        """<base><suffix>, atau <base>-1<suffix> dst. bila sudah ada (tanpa ikut link)."""
        name, n = base + suffix, 1
        while self.exists(name):
            name = "%s-%d%s" % (base, n, suffix)
            n += 1
        return name

    def create_temp(self, hint=""):
        for _ in range(20):
            name = _rand_name(hint)
            try:
                fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                             0o600, dir_fd=self.fd)
            except FileExistsError:
                continue
            return _PosixNewFile(self, name, fd)
        raise OSError(errno.EEXIST, "nama sementara tidak tersedia")

    def unlink_if_same(self, name, st):
        cur = self.lstat(name)
        if cur is None:
            return
        if (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino):
            raise FileChanged()
        os.unlink(name, dir_fd=self.fd)

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            finally:
                self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        self.close()


class _PosixNewFile:
    def __init__(self, d, name, fd):
        self.dir, self.name, self.fd = d, name, fd
        self.final = ""

    def write(self, data):
        view = memoryview(data)
        while view:
            n = os.write(self.fd, view)
            view = view[n:]

    def fsync(self):
        os.fsync(self.fd)

    def read_back(self):
        os.lseek(self.fd, 0, os.SEEK_SET)
        out = []
        while True:
            b = os.read(self.fd, CHUNK)
            if not b:
                return b"".join(out)
            out.append(b)

    def chown(self, uid, gid, mode=None):
        try:
            os.fchown(self.fd, int(uid), int(gid))
        except (OSError, ValueError, TypeError):
            pass
        if mode is not None:
            try:
                os.fchmod(self.fd, int(mode) & 0o777)
            except (OSError, ValueError, TypeError):
                pass

    def size(self):
        return os.fstat(self.fd).st_size

    def commit(self, final):
        """Beri nama akhir `final` di folder yang sama, tanpa menimpa apa pun."""
        if "/" in final or final in ("", ".", ".."):
            raise UnsafePath("nama file tidak valid")
        mine = os.fstat(self.fd)
        try:
            os.link(self.name, final, src_dir_fd=self.dir.fd, dst_dir_fd=self.dir.fd,
                    follow_symlinks=False)
        except FileExistsError:
            raise FileExistsError(errno.EEXIST, "sudah ada file %s" % final)
        except OSError as e:
            if e.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EMLINK,
                               errno.EXDEV, errno.ENOSYS, errno.EACCES):
                raise
            # FAT / exFAT (USB) tanpa hard link: rename setelah dicek kosong
            if self.dir.exists(final):
                raise FileExistsError(errno.EEXIST, "sudah ada file %s" % final)
            os.rename(self.name, final, src_dir_fd=self.dir.fd, dst_dir_fd=self.dir.fd)
        else:
            self.dir.unlink_if_same(self.name, mine)
        self.final = final
        return os.path.join(self.dir.path, final)

    def discard(self):
        try:
            if not self.final:
                os.unlink(self.name, dir_fd=self.dir.fd)
        except OSError:
            pass
        self.close()

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            finally:
                self.fd = None


class _PosixFile:
    def __init__(self, path, write=False, delete=False, expect=None):
        self.path = os.path.abspath(path)
        dir_path, self.name = os.path.split(self.path)
        if not self.name:
            raise UnsafePath("path bukan file")
        self.dir = _PosixDir(dir_path)
        self.fd = None
        self.writable = False
        try:
            base = os.O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_NOCTTY
            fd = None
            if write:
                try:
                    fd = os.open(self.name, os.O_RDWR | base, dir_fd=self.dir.fd)
                    self.writable = True
                except OSError as e:
                    if e.errno not in (errno.EROFS, errno.EACCES, errno.EPERM, errno.ETXTBSY):
                        raise
            if fd is None:
                fd = os.open(self.name, os.O_RDONLY | base, dir_fd=self.dir.fd)
            self.fd = fd
            self.st = os.fstat(fd)
            if not stat.S_ISREG(self.st.st_mode):
                raise UnsafePath("bukan file biasa")
            if expect and tuple(expect) != (self.st.st_dev, self.st.st_ino):
                raise FileChanged()
            _blocking(fd)
        except OSError as e:
            self.close()
            if e.errno == errno.ELOOP and not isinstance(e, UnsafePath):
                raise UnsafePath("file adalah symlink")
            raise
        except BaseException:
            self.close()
            raise

    @property
    def size(self):
        return self.st.st_size

    @property
    def identity(self):
        return (self.st.st_dev, self.st.st_ino)

    @property
    def owner(self):
        return {"uid": self.st.st_uid, "gid": self.st.st_gid, "mode": self.st.st_mode & 0o7777}

    def read(self, n=CHUNK):
        return os.read(self.fd, n)

    def chunks(self):
        os.lseek(self.fd, 0, os.SEEK_SET)
        while True:
            b = os.read(self.fd, CHUNK)
            if not b:
                return
            yield b

    def read_all(self):
        return b"".join(self.chunks())

    def check_same(self):
        cur = self.dir.lstat(self.name)
        if cur is None or (cur.st_dev, cur.st_ino) != self.identity:
            raise FileChanged()

    def delete(self, wipe=False):
        """Hapus file yang dibuka (bukan yang kebetulan bernama sama sekarang).
        wipe: isi ditimpa nol lewat handle sesudah nama dihapus (hanya bila file
        tidak punya hard link lain)."""
        self.check_same()
        st = os.fstat(self.fd)
        os.unlink(self.name, dir_fd=self.dir.fd)
        if wipe and self.writable and st.st_nlink == 1:
            _zero_fd(self.fd, st.st_size)

    def copy_to_fd(self, out_fd):
        for b in self.chunks():
            view = memoryview(b)
            while view:
                n = os.write(out_fd, view)
                view = view[n:]

    def rename_into(self, dest_dir, dest_name):
        """Pindahkan (rename) ke folder lain di filesystem yang sama, tanpa menimpa."""
        self.check_same()
        if dest_dir.exists(dest_name):
            raise FileExistsError(errno.EEXIST, "sudah ada file %s" % dest_name)
        os.rename(self.name, dest_name, src_dir_fd=self.dir.fd, dst_dir_fd=dest_dir.fd)
        return os.path.join(dest_dir.path, dest_name)

    def close(self):
        if getattr(self, "fd", None) is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None
        d = getattr(self, "dir", None)
        if d is not None:
            d.close()

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        self.close()


def _zero_fd(fd, size):
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        block = b"\0" * min(max(size, 1), CHUNK)
        left = size
        while left > 0:
            left -= os.write(fd, block[:left])
        os.fsync(fd)
    except OSError:
        pass


# ==============================================================================
# Windows (lewat lapisan WinApi supaya bisa dites dengan tiruan)
# ==============================================================================
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
DELETE = 0x00010000
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
OPEN_EXISTING = 3
CREATE_NEW = 1
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
FILE_ATTRIBUTE_NORMAL = 0x80
FILE_TYPE_DISK = 1
FILE_READ_ATTRIBUTES = 0x80
FILE_SHARE_DELETE = 0x4
ERROR_SHARING_VIOLATION = 32
ERROR_ACCESS_DENIED = 5
# Reparse points that redirect to another path (symlink, junction / mount point,
# app execution alias) are refused. Others (OneDrive / cloud files, dedup, WOF
# compression) are ordinary files with a filter driver and stay allowed.
NAME_SURROGATE = 0x20000000
IO_REPARSE_TAG_APPEXECLINK = 0x8000001B


def is_link_tag(tag):
    tag = int(tag or 0)
    return bool(tag & NAME_SURROGATE) or tag in (IO_REPARSE_TAG_APPEXECLINK, 0)


class WinApi:
    """ctypes kernel32 (hanya dipakai di Windows)."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self.ct, self.wt = ctypes, wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.HANDLE]
        k.CreateFileW.restype = wintypes.HANDLE
        k.GetFileType.argtypes = [wintypes.HANDLE]
        k.GetFileType.restype = wintypes.DWORD
        k.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR,
                                                wintypes.DWORD, wintypes.DWORD]
        k.GetFinalPathNameByHandleW.restype = wintypes.DWORD
        k.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                 ctypes.c_void_p, wintypes.DWORD]
        k.SetFileInformationByHandle.restype = wintypes.BOOL
        k.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k.GetFileInformationByHandle.restype = wintypes.BOOL
        k.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                               ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        k.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        k.SetFilePointerEx.argtypes = [wintypes.HANDLE, ctypes.c_longlong,
                                       ctypes.c_void_p, wintypes.DWORD]
        k.FlushFileBuffers.argtypes = [wintypes.HANDLE]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        self.k = k

    def _err(self, what):
        code = self.ct.get_last_error()
        e = OSError(None, "%s gagal (kode %d)" % (what, code))
        e.winerror = code
        return e

    def open(self, path, access, share, disposition, flags):
        h = self.k.CreateFileW(path, access, share, None, disposition, flags, None)
        if h in (None, 0, self.ct.c_void_p(-1).value):
            raise self._err("CreateFileW")
        return h

    def tag(self, h):
        """Reparse tag (FileAttributeTagInfo), 0 bila bukan reparse point."""
        buf = (self.wt.DWORD * 2)()
        k = self.k
        k.GetFileInformationByHandleEx.argtypes = [self.wt.HANDLE, self.ct.c_int,
                                                   self.ct.c_void_p, self.wt.DWORD]
        if not k.GetFileInformationByHandleEx(h, 9, self.ct.byref(buf), 8):
            raise self._err("GetFileInformationByHandleEx")
        return int(buf[1]) if int(buf[0]) & FILE_ATTRIBUTE_REPARSE_POINT else 0

    def info(self, h):
        """(atribut, tipe file, jumlah link, ukuran, id file)"""
        class BHFI(self.ct.Structure):
            _fields_ = [("attrs", self.wt.DWORD), ("c", self.wt.DWORD * 2),
                        ("a", self.wt.DWORD * 2), ("w", self.wt.DWORD * 2),
                        ("vol", self.wt.DWORD), ("size_hi", self.wt.DWORD),
                        ("size_lo", self.wt.DWORD), ("links", self.wt.DWORD),
                        ("idx_hi", self.wt.DWORD), ("idx_lo", self.wt.DWORD)]
        b = BHFI()
        if not self.k.GetFileInformationByHandle(h, self.ct.byref(b)):
            raise self._err("GetFileInformationByHandle")
        return (int(b.attrs), int(self.k.GetFileType(h)), int(b.links),
                (int(b.size_hi) << 32) | int(b.size_lo),
                (int(b.vol), int(b.idx_hi), int(b.idx_lo)))

    def final_path(self, h):
        buf = self.ct.create_unicode_buffer(32768)
        n = self.k.GetFinalPathNameByHandleW(h, buf, 32768, 0)
        if not n:
            raise self._err("GetFinalPathNameByHandleW")
        return buf.value

    def set_delete(self, h):
        flag = self.ct.c_ubyte(1)
        if not self.k.SetFileInformationByHandle(h, 4, self.ct.byref(flag), 1):
            raise self._err("hapus file")

    def rename(self, h, dest):
        ct, wt = self.ct, self.wt

        class FRI(ct.Structure):
            _fields_ = [("flags", wt.DWORD), ("root", wt.HANDLE), ("length", wt.DWORD),
                        ("name", ct.c_wchar * 1)]
        raw = ct.create_string_buffer(ct.sizeof(FRI) + (len(dest) + 1) * 2)
        fri = FRI.from_buffer(raw)
        fri.flags = 0                    # ReplaceIfExists = FALSE
        fri.root = None
        fri.length = len(dest) * 2
        ct.memmove(ct.addressof(raw) + FRI.name.offset, ct.create_unicode_buffer(dest),
                   (len(dest) + 1) * 2)
        if not self.k.SetFileInformationByHandle(h, 3, raw, len(raw)):
            raise self._err("ganti nama file")

    def read(self, h, n):
        buf = self.ct.create_string_buffer(n)
        got = self.wt.DWORD(0)
        if not self.k.ReadFile(h, buf, n, self.ct.byref(got), None):
            raise self._err("ReadFile")
        return buf.raw[:got.value]

    def write(self, h, data):
        view = bytes(data)
        while view:
            got = self.wt.DWORD(0)
            part = view[:CHUNK]
            if not self.k.WriteFile(h, part, len(part), self.ct.byref(got), None):
                raise self._err("WriteFile")
            view = view[got.value:]

    def seek0(self, h):
        self.k.SetFilePointerEx(h, 0, None, 0)

    def flush(self, h):
        self.k.FlushFileBuffers(h)

    def close(self, h):
        self.k.CloseHandle(h)


_win_api = None


def win_api():
    global _win_api
    if _win_api is None:
        _win_api = WinApi()
    return _win_api


def _strip_final(p):
    p = str(p or "")
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    if p.startswith("\\\\?\\"):
        return p[4:]
    return p


def _ncase(p):
    return os.path.normcase(os.path.normpath(p)).rstrip("\\/")


def _reparse_parts(path, lstat_fn=None):
    """Komponen `path` yang merupakan link: symlink, junction / mount point (bukan
    folder OneDrive / cloud, yang juga reparse point)."""
    lstat_fn = lstat_fn or os.lstat
    out = []
    cur = os.path.abspath(path)
    while True:
        parent = os.path.dirname(cur)
        if parent == cur:
            return out
        try:
            st = lstat_fn(cur)
            if stat.S_ISLNK(st.st_mode) or (
                    getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT
                    and is_link_tag(getattr(st, "st_reparse_tag", 0))):
                out.append(cur)
        except OSError:
            pass
        cur = parent


def _win_check_handle(api, h, path, lstat_fn=None):
    """Path akhir handle harus sama dengan path yang diminta; bila beda (nama
    pendek 8.3, drive subst) tidak boleh ada reparse point di path itu."""
    final = _strip_final(api.final_path(h))
    if _ncase(final) == _ncase(os.path.abspath(path)):
        return
    bad = _reparse_parts(os.path.dirname(os.path.abspath(path)), lstat_fn)
    if bad:
        raise UnsafePath("folder %s adalah junction / symlink" % bad[0])


class _WinDir:
    def __init__(self, path, api=None, lstat_fn=None):
        self.api = api or win_api()
        self.lstat_fn = lstat_fn or os.lstat
        self.path = os.path.abspath(path)
        bad = _reparse_parts(self.path, self.lstat_fn)
        if bad:
            raise UnsafePath("folder %s adalah junction / symlink" % bad[0])
        if not os.path.isdir(self.path):
            raise FileNotFoundError(errno.ENOENT, "folder tidak ada: %s" % self.path)
        self.fd = None

    def exists(self, name):
        try:
            self.lstat_fn(os.path.join(self.path, name))
            return True
        except OSError:
            return False

    free_name = _PosixDir.free_name

    def create_temp(self, hint=""):
        for _ in range(20):
            full = os.path.join(self.path, _rand_name(hint))
            try:
                h = self.api.open(full, GENERIC_READ | GENERIC_WRITE | DELETE, 0, CREATE_NEW,
                                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT)
            except OSError as e:
                if getattr(e, "winerror", 0) in (80, 183):   # sudah ada
                    continue
                raise
            nf = _WinNewFile(self, full, h)
            try:
                _win_check_handle(self.api, h, full, self.lstat_fn)
            except BaseException:
                nf.discard()
                raise
            return nf
        raise OSError(errno.EEXIST, "nama sementara tidak tersedia")

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        self.close()


class _WinNewFile:
    def __init__(self, d, full, h):
        self.dir, self.full, self.h = d, full, h
        self.name = os.path.basename(full)
        self.final = ""

    def write(self, data):
        self.dir.api.write(self.h, data)

    def fsync(self):
        self.dir.api.flush(self.h)

    def read_back(self):
        api = self.dir.api
        api.seek0(self.h)
        out = []
        while True:
            b = api.read(self.h, CHUNK)
            if not b:
                return b"".join(out)
            out.append(b)

    def chown(self, uid, gid, mode=None):
        pass

    def commit(self, final):
        if any(c in final for c in "\\/:") or final in ("", ".", ".."):
            raise UnsafePath("nama file tidak valid")
        dest = os.path.join(self.dir.path, final)
        try:
            self.dir.api.rename(self.h, dest)
        except OSError as e:
            if getattr(e, "winerror", 0) in (80, 183):
                raise FileExistsError(errno.EEXIST, "sudah ada file %s" % final)
            raise
        self.final = final
        self.close()
        return dest

    def discard(self):
        if self.h is not None and not self.final:
            try:
                self.dir.api.set_delete(self.h)
            except OSError:
                pass
        self.close()

    def close(self):
        if self.h is not None:
            try:
                self.dir.api.close(self.h)
            finally:
                self.h = None


class _WinFile:
    def __init__(self, path, write=False, delete=False, expect=None, api=None, lstat_fn=None):
        self.api = api or win_api()
        self.lstat_fn = lstat_fn or os.lstat
        self.path = os.path.abspath(path)
        self.name = os.path.basename(self.path)
        self.dir = None
        self.h = None
        self.writable = False
        self.can_delete = False
        # 1. probe the name itself (no link followed): what is it?
        probe = self.api.open(self.path, FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT)
        try:
            attrs, _t, _l, _s, ident = self.api.info(probe)
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT and is_link_tag(self.api.tag(probe)):
                raise UnsafePath("file adalah symlink / reparse point")
            if attrs & FILE_ATTRIBUTE_DIRECTORY:
                raise UnsafePath("bukan file biasa")
            # cloud / dedup files are opened through their filter (not the raw point)
            flags = 0 if attrs & FILE_ATTRIBUTE_REPARSE_POINT else FILE_FLAG_OPEN_REPARSE_POINT
            self._open_real(write, delete, flags)
        finally:
            self.api.close(probe)
        try:
            attrs, ftype, links, size, ident2 = self.api.info(self.h)
            if ident2 != ident:
                raise FileChanged()          # swapped between probe and open
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT and flags:
                raise UnsafePath("file adalah symlink / reparse point")
            if attrs & FILE_ATTRIBUTE_DIRECTORY or ftype != FILE_TYPE_DISK:
                raise UnsafePath("bukan file biasa")
            _win_check_handle(self.api, self.h, self.path, self.lstat_fn)
            self.links, self._size = links, size
            self.dir = _WinDir.__new__(_WinDir)
            self.dir.api, self.dir.lstat_fn = self.api, self.lstat_fn
            self.dir.path, self.dir.fd = os.path.dirname(self.path), None
        except BaseException:
            self.close()
            raise

    def _open_real(self, write, delete, flags):
        tries = []
        base = GENERIC_READ
        if write and delete:
            tries.append((base | GENERIC_WRITE | DELETE, True, True))
        if delete:
            tries.append((base | DELETE, False, True))
        tries.append((base, False, False))
        last = None
        for access, w, d in tries:
            try:
                # share READ only: nobody writes, renames or deletes it meanwhile
                self.h = self.api.open(self.path, access, FILE_SHARE_READ, OPEN_EXISTING, flags)
            except OSError as e:
                last = e
                if getattr(e, "winerror", 0) in (ERROR_SHARING_VIOLATION, ERROR_ACCESS_DENIED):
                    continue
                raise
            self.writable, self.can_delete = w, d
            return
        if delete:
            # in use by another program: read it (shared), no delete
            try:
                self.h = self.api.open(self.path, base, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                       OPEN_EXISTING, flags)
                return
            except OSError as e:
                last = e
        raise last or OSError(errno.EACCES, "file tidak bisa dibuka")

    @property
    def size(self):
        return self._size

    @property
    def identity(self):
        return None

    @property
    def owner(self):
        return {}

    def read(self, n=CHUNK):
        return self.api.read(self.h, n)

    def chunks(self):
        self.api.seek0(self.h)
        while True:
            b = self.api.read(self.h, CHUNK)
            if not b:
                return
            yield b

    def read_all(self):
        return b"".join(self.chunks())

    def check_same(self):
        return None     # file and folder cannot be renamed while the handle is open

    def delete(self, wipe=False):
        if not self.can_delete:
            raise PermissionError(errno.EACCES, "file sedang dipakai program lain")
        self.api.set_delete(self.h)       # fails (read-only, write-protected): nothing lost
        if wipe and self.writable and self.links <= 1:
            try:
                self.api.seek0(self.h)
                left = self._size
                block = b"\0" * min(max(left, 1), CHUNK)
                while left > 0:
                    self.api.write(self.h, block[:left])
                    left -= len(block[:left])
                self.api.flush(self.h)
            except OSError:
                pass

    def copy_to_fd(self, out_fd):
        for b in self.chunks():
            view = memoryview(b)
            while view:
                n = os.write(out_fd, view)
                view = view[n:]

    def rename_into(self, dest_dir, dest_name):
        raise OSError(errno.EXDEV, "salin lalu hapus")

    def close(self):
        if self.h is not None:
            try:
                self.api.close(self.h)
            finally:
                self.h = None

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        self.close()


# ==============================================================================
# API umum
# ==============================================================================
def SafeFile(path, write=False, delete=False, expect=None, **kw):
    """File biasa yang sudah dibuka dan dicek (lihat docstring modul).
    write: coba buka untuk ditulis (wipe); gagal (media hanya-baca) -> baca saja.
    delete: (Windows) minta hak hapus lewat handle.
    expect: (st_dev, st_ino) dari pemeriksaan sebelumnya; beda -> FileChanged."""
    if IS_WINDOWS or kw.get("api") is not None:
        return _WinFile(path, write=write, delete=delete, expect=expect, **kw)
    return _PosixFile(path, write=write, delete=delete, expect=expect)


def SafeDir(path, **kw):
    if IS_WINDOWS or kw.get("api") is not None:
        return _WinDir(path, **kw)
    return _PosixDir(path)


def move_file(src, dest, copy_only=False, **kw):
    """Pindahkan file biasa `src` ke `dest` (folder milik agent, nama belum ada).
    Link / file khusus -> UnsafePath; tidak ada yang dihapus kecuali `src` yang
    sudah dibuka. copy_only: salin saja. Mengembalikan path tujuan."""
    dest = os.path.abspath(dest)
    with SafeFile(src, delete=not copy_only, **kw) as sf:
        with SafeDir(os.path.dirname(dest), **kw) as d:
            name = os.path.basename(dest)
            if not copy_only and not IS_WINDOWS and kw.get("api") is None:
                try:
                    return sf.rename_into(d, name)
                except OSError as e:
                    if e.errno != errno.EXDEV:
                        raise
            nf = d.create_temp(".move")
            try:
                for b in sf.chunks():
                    nf.write(b)
                nf.fsync()
                if sf.owner:
                    nf.chown(sf.owner["uid"], sf.owner["gid"], sf.owner["mode"])
                out = nf.commit(name)
            except BaseException:
                nf.discard()
                raise
            nf.close()
            if not copy_only:
                try:
                    sf.delete()
                except OSError:
                    try:
                        os.remove(out)     # agent-owned folder: no two copies
                    except OSError:
                        pass
                    raise
            return out
