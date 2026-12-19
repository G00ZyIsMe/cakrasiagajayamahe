#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CAKRA-81: popup singkat untuk pengguna PC saat DLP bertindak (salinan
clipboard dikosongkan, cetak dibatalkan, file dienkripsi).

Windows: WTSSendMessageW ke sesi pengguna. Cara ini jalan dari service SYSTEM
(sesi 0, daemon DLP) maupun dari task di sesi pengguna (clipboard watch), dan
tidak menunggu pengguna menekan OK (bWait=False), jadi agent tidak tertahan.
Sesi tujuan: sesi proses ini bila bukan sesi 0, selain itu sesi konsol aktif.
Linux (CAKRA-87): notify-send ke sesi pengguna ini (proses unit systemd --user).
OS lain: hanya baris log.

Isi popup tidak pernah memuat data sensitif itu sendiri; hanya jenis tindakan
dan nama dokumen/file.
"""

import re
import sys
import threading
import time

TITLE = "Cakra Siaga - Perlindungan Data"
MB_OK = 0x0
MB_ICONWARNING = 0x30
MB_SETFOREGROUND = 0x10000
MB_TOPMOST = 0x40000
NO_SESSION = 0xFFFFFFFF

MESSAGES = {
    "clipboard": ("Salinan diblokir.\n\nTeks atau file yang Anda salin berisi data "
                  "sensitif ({what}). Clipboard sudah dikosongkan.\n\nHubungi admin TI "
                  "bila ini pekerjaan resmi."),
    "print": ("Cetak dibatalkan.\n\nDokumen \"{name}\" berisi data sensitif ({what}) "
              "dan tidak boleh dicetak.\n\nHubungi admin TI bila ini pekerjaan resmi."),
    # CAKRA-67: aplikasi chat desktop ({dest} = nama aplikasi)
    "chatapp_clipboard": ("Tempel ke {dest} diblokir.\n\nTeks atau file yang Anda salin "
                          "berisi data sensitif ({what}) dan tidak boleh dikirim lewat "
                          "aplikasi chat. Clipboard sudah dikosongkan.\n\nHubungi admin TI "
                          "bila ini pekerjaan resmi."),
    "chatapp_file": ("Kiriman lewat {dest} diblokir.\n\nFile \"{name}\" berisi data sensitif "
                     "({what}). Salinannya di folder {dest} dipindah ke karantina.\n\n"
                     "Hubungi admin TI bila ini pekerjaan resmi."),
    "chatapp_open": ("Peringatan dari Cakra Siaga.\n\nFile \"{name}\" berisi data sensitif "
                     "({what}) dan sedang dibuka oleh {dest}. Data sensitif tidak boleh dikirim "
                     "lewat aplikasi chat; kejadian ini dilaporkan ke admin TI."),
    "encrypt": ("File dienkripsi.\n\n\"{name}\" berisi data sensitif ({what}), jadi "
                "disimpan sebagai \"{dest}\". Salinan biasa sudah dihapus.\n\nFile ini "
                "hanya bisa dibuka oleh admin TI."),
}

_lock = threading.Lock()
_last = {}
REPEAT_SECONDS = 10   # popup yang sama tidak diulang dalam jendela ini


def _clean(value, limit=80):
    # a document name can carry the data itself (a NIK in the title): long digit runs
    # are hidden, the popup never shows them
    text = " ".join(re.sub(r"\d{6,}", "***", str(value or "")).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def message(kind, name="", what="", dest=""):
    tpl = MESSAGES.get(kind)
    if not tpl:
        return ""
    return tpl.format(name=_clean(name) or "dokumen", what=_clean(what, 60) or "data pribadi",
                      dest=_clean(dest) or ("aplikasi chat" if kind.startswith("chatapp")
                                            else ""))


def _session_id():
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.windll.kernel32
    sid = wintypes.DWORD(0)
    if kernel32.ProcessIdToSessionId(kernel32.GetCurrentProcessId(), ctypes.byref(sid)) \
            and sid.value != 0:
        return sid.value
    return kernel32.WTSGetActiveConsoleSessionId()


def _send_windows(title, text, timeout):
    import ctypes
    from ctypes import wintypes
    session = _session_id()
    if session == NO_SESSION:
        return False
    wts = ctypes.windll.wtsapi32
    wts.WTSSendMessageW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                    wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD,
                                    wintypes.DWORD, wintypes.DWORD,
                                    ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
    wts.WTSSendMessageW.restype = wintypes.BOOL
    resp = wintypes.DWORD(0)
    style = MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND
    # panjang dalam BYTE (UTF-16), tanpa terminator
    ok = wts.WTSSendMessageW(None, session, title, len(title) * 2, text, len(text) * 2,
                             style, int(timeout), ctypes.byref(resp), False)
    return bool(ok)


def _default_sender(title, text, timeout):
    if sys.platform == "win32":
        try:
            return _send_windows(title, text, timeout)
        except Exception as e:  # popup tidak boleh menghentikan agent
            print("[notice] popup gagal: %s" % e)
            return False
    if sys.platform.startswith("linux"):
        # CAKRA-87: proses sesi pengguna (unit systemd --user): notify-send ke sesi ini
        try:
            import getpass
            import cakra_platform
            if cakra_platform.notify_user(title, text, user=getpass.getuser()):
                return True
        except Exception as e:  # popup tidak boleh menghentikan agent
            print("[notice] popup gagal: %s" % e)
    print("[notice] %s" % text.replace("\n", " "))
    return False


sender = _default_sender   # tes menggantinya


def notify(kind, name="", what="", dest="", timeout=30, key=None, now=None):
    """Tampilkan popup jenis `kind` (clipboard, print, encrypt). True bila terkirim.
    Popup yang sama (kind + key) tidak diulang dalam REPEAT_SECONDS."""
    text = message(kind, name=name, what=what, dest=dest)
    if not text:
        return False
    now = time.time() if now is None else now
    mark = (kind, key if key is not None else name)
    with _lock:
        if now - _last.get(mark, 0) < REPEAT_SECONDS:
            return False
        _last[mark] = now
        if len(_last) > 256:
            for k in sorted(_last, key=_last.get)[:128]:
                _last.pop(k, None)
    try:
        return bool(sender(TITLE, text, timeout))
    except Exception as e:
        print("[notice] popup gagal: %s" % e)
        return False
