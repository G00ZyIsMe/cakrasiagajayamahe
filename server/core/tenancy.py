"""Multi-tenancy helpers — fase 1: kolom tenant_id + filter terpusat.

Desain:
  - Header HTTP `X-Garuda-Tenant` memilih tenant konteks (default "default").
  - Kolom tenant_id ditambah ke tabel SIEM lewat migrasi ringan saat init_db.
  - Semua query tenant-scoped dilewatkan helper `resolve_tenant()` /
    `tenant_where()` supaya tidak ada klausa WHERE tenant yang ditulis tangan
    di banyak tempat.
"""
from __future__ import annotations

import re

DEFAULT_TENANT = "default"
_HEADER = "x-garuda-tenant"
_ALLOWED = re.compile(r"[^a-zA-Z0-9_.-]+")


def normalize(raw: str | None) -> str:
    """Normalisasi nama tenant; kosong/aneh → default. Maks 64 karakter."""
    val = _ALLOWED.sub("", str(raw or "").strip())[:64]
    return val or DEFAULT_TENANT


def from_headers(headers) -> str:
    """Ekstrak tenant dari request headers (case-insensitive di Starlette)."""
    if headers is None:
        return DEFAULT_TENANT
    try:
        return normalize(headers.get(_HEADER))
    except Exception:
        return DEFAULT_TENANT


def tenant_where(column: str, tenant: str) -> tuple[str, list]:
    """Klausa SQL terpusat. tenant=None → tidak memfilter (lihat semua)."""
    if tenant is None:
        return "", []
    return " AND %s=?" % column, [tenant]


def ensure_column(cursor, table: str, column: str = "tenant_id") -> None:
    """Migrasi ringan: tambahkan kolom tenant bila belum ada (existing DB)."""
    cols = {str(r[1]) for r in cursor.execute("PRAGMA table_info(%s)" % table)}
    if column not in cols:
        cursor.execute(
            "ALTER TABLE %s ADD COLUMN %s TEXT NOT NULL DEFAULT '%s'"
            % (table, column, DEFAULT_TENANT))
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_%s_tenant ON %s(%s)"
            % (table, table, column))
