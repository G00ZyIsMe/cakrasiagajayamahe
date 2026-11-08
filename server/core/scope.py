"""Scope-Lock by Design — ROE TNI AD style: protokol di KODE, bukan dokumen.

Setiap aksi yang menyentuh target (scout probe, fleet SSH, terminal interaktif)
WAJIB memanggil `enforce()` sebelum paket/perintah pertama. Target di luar
manifest → ScopeViolation + audit SCOPE_VIOLATION. Tidak ada bypass lewat UI.

Perbaikan dari GarudaSecOps:
  - `enforce()` mengembalikan target yang sudah divalidasi (parse-don't-validate),
    sehingga pemanggil memakai nilai yang dijamin in-scope, bukan string mentah.
  - Manifest dimuat sekali lalu di-cache dengan mtime check (tidak baca disk tiap call,
    tapi tetap honor perubahan file saat demo).
"""
from __future__ import annotations

import json
import os
from urllib.parse import urlparse

MANIFEST = os.environ.get("SCOPE_MANIFEST", "/app/tools/scope.manifest.json")


class ScopeViolation(Exception):
    """Target berada di luar Rules of Engagement (scope.manifest.json)."""


_cache: dict = {"mtime": -1.0, "targets": []}


def _load() -> list[dict]:
    try:
        mtime = os.path.getmtime(MANIFEST)
    except OSError:
        mtime = -1.0
    if mtime != _cache["mtime"]:
        with open(MANIFEST, encoding="utf-8") as f:
            _cache["targets"] = json.load(f).get("allowed_targets", [])
        _cache["mtime"] = mtime
    return _cache["targets"]


def allowed_targets() -> list[dict]:
    return list(_load())


def _host_of(target: str) -> str:
    """Normalisasi target jadi host murni (terima 'host', 'host:port', atau URL)."""
    t = target.strip()
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    return t.split(":", 1)[0].strip().lower()


def enforce(target: str, actor: str = "scope-lock") -> str:
    """Validasi target ada di ROE. Kembalikan host yang tervalidasi, atau raise.

    Pemanggil HARUS memakai nilai kembalian (sudah dinormalisasi), bukan input mentah.
    SCOPE_STRICT=false (mode testing/benchmark) → audit warning tapi TIDAK refuse;
    default strict=true → hard-refuse target di luar manifest."""
    from . import events  # import lokal: hindari circular import

    host = _host_of(target)
    allowed = {t["value"].lower() for t in _load()}
    # Subnet lab merah diizinkan by-design (sama seperti versi lama).
    if host in allowed or host.startswith("172.28.100."):
        print(f"[scope-lock] {host} dalam ROE")
        return host

    strict = os.environ.get("SCOPE_STRICT", "true").lower() not in ("0", "false", "no", "off")
    if not strict:  # mode testing: izinkan tapi catat — untuk benchmark agent di server luar
        events.audit(actor, "SCOPE_RELAXED",
                     f"ALLOWED (strict off): {host} di luar manifest — mode testing/benchmark")
        print(f"[scope-lock] {host} di luar ROE tapi diizinkan (SCOPE_STRICT off)")
        return host

    events.audit(actor, "SCOPE_VIOLATION",
                 f"REFUSED: {host} tidak ada di scope.manifest — hard-refuse by design")
    raise ScopeViolation(
        f"'{host}' bukan wilayah izin (scope.manifest.json). "
        "Rules of Engagement diberlakukan di kode — permintaan ditolak.")
