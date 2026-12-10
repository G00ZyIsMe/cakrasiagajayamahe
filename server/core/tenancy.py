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


# ── tenant registry (CRUD) ───────────────────────────────────
# Nama tenant tetap string agar kompatibel dengan header X-Garuda-Tenant;
# metadata (display/status/note) hidup di tabel `tenants`.
_TENANT_TABLES = (
    "siem_sources", "siem_events", "siem_detections", "siem_incidents",
    "dlp_detections", "dlp_labels", "dlp_suppressions", "dlp_actions",
    "dspm_repos", "dspm_scans", "dspm_findings", "ueba_scores",
)


def _now() -> float:
    import time
    return time.time()


def _audit(actor: str, action: str, detail: str) -> None:
    from . import events
    events.audit(actor, action, detail)


def _discovered() -> set[str]:
    """Nama tenant yang sudah punya data di tabel ber-tenant_id."""
    from . import events
    out = {DEFAULT_TENANT}
    with events.db() as c:
        for tbl in _TENANT_TABLES:
            try:
                rows = c.execute(
                    "SELECT DISTINCT tenant_id FROM %s WHERE tenant_id IS NOT NULL LIMIT 1000"
                    % tbl).fetchall()
                out.update(str(r[0]) for r in rows if r[0])
            except Exception:
                continue
    return out


def init_default() -> None:
    """Pastikan tenant default punya baris metadata."""
    from . import events
    with events.db() as c:
        c.execute(
            "INSERT OR IGNORE INTO tenants(name, display_name, status, note, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?)",
            (DEFAULT_TENANT, "Default", "active", "Tenant bawaan sistem", _now(), _now()))


def list_tenants() -> list[dict]:
    """Metadata semua tenant, termasuk tenant yang hanya muncul dari data lama."""
    from . import events
    init_default()
    discovered = _discovered()
    with events.db() as c:
        rows = c.execute("SELECT * FROM tenants ORDER BY name").fetchall()
        meta = {str(r["name"]): dict(r) for r in rows}
        counts: dict[str, int] = {}
        for tbl in _TENANT_TABLES:
            try:
                for r in c.execute(
                        "SELECT tenant_id, COUNT(*) AS n FROM %s GROUP BY tenant_id" % tbl):
                    if r[0]:
                        counts[str(r[0])] = counts.get(str(r[0]), 0) + int(r[1])
            except Exception:
                continue
    names = sorted(discovered | set(meta))
    out = []
    for name in names:
        m = meta.get(name, {})
        out.append({
            "name": name,
            "display_name": m.get("display_name") or name,
            "status": m.get("status") or "active",
            "note": m.get("note") or "",
            "created_at": m.get("created_at"),
            "updated_at": m.get("updated_at"),
            "records": counts.get(name, 0),
        })
    return out


def names() -> list[str]:
    return [t["name"] for t in list_tenants()]


def get_tenant(name: str) -> dict | None:
    name = normalize(name)
    for t in list_tenants():
        if t["name"] == name:
            return t
    return None


def create_tenant(name: str, display_name: str = "", note: str = "",
                  actor: str = "panel") -> dict:
    from . import events
    name = normalize(name)
    if name == DEFAULT_TENANT:
        raise ValueError("tenant 'default' sudah ada dan tidak bisa dibuat ulang")
    if any(t["name"] == name for t in list_tenants()):
        raise ValueError(f"tenant '{name}' sudah ada")
    ts = _now()
    with events.db() as c:
        c.execute(
            "INSERT INTO tenants(name, display_name, status, note, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?)",
            (name, (display_name or name).strip()[:128], "active", (note or "")[:500], ts, ts))
    _audit(actor, "TENANT_CREATED", f"tenant={name}")
    return get_tenant(name) or {"name": name}


def update_tenant(name: str, display_name: str | None = None, status: str | None = None,
                  note: str | None = None, actor: str = "panel") -> dict:
    from . import events
    name = normalize(name)
    current = get_tenant(name)
    if not current:
        raise ValueError(f"tenant '{name}' tidak ditemukan")
    status = (status or current.get("status") or "active").strip().lower()
    if status not in ("active", "disabled"):
        raise ValueError("status tenant harus active atau disabled")
    sets, vals = [], []
    if display_name is not None:
        sets.append("display_name=?"); vals.append(display_name.strip()[:128] or name)
    if status is not None:
        sets.append("status=?"); vals.append(status)
    if note is not None:
        sets.append("note=?"); vals.append(note[:500])
    sets.append("updated_at=?"); vals.append(_now())
    vals.append(name)
    with events.db() as c:
        c.execute(f"UPDATE tenants SET {', '.join(sets)} WHERE name=?", vals)
    _audit(actor, "TENANT_UPDATED", f"tenant={name} status={status}")
    return get_tenant(name) or current


def delete_tenant(name: str, force: bool = False, actor: str = "panel") -> dict:
    """Hapus tenant. Default tidak bisa dihapus. Bila masih punya data,
    wajib force=true — lalu semua baris tenant_id ikut dibersihkan."""
    from . import events
    name = normalize(name)
    if name == DEFAULT_TENANT:
        raise ValueError("tenant 'default' tidak boleh dihapus")
    current = get_tenant(name)
    if not current:
        raise ValueError(f"tenant '{name}' tidak ditemukan")
    if int(current.get("records") or 0) > 0 and not force:
        raise ValueError(
            f"tenant '{name}' masih punya {current['records']} baris data; "
            "kirim force=true untuk menghapus data tenant sekaligus")
    with events.db() as c:
        bound = c.execute("SELECT COUNT(*) FROM users WHERE tenant_id=?", (name,)).fetchone()[0]
    if bound:
        raise ValueError(f"tenant '{name}' masih punya {bound} user; pindahkan dulu")
    deleted = {}
    with events.db() as c:
        for tbl in _TENANT_TABLES:
            try:
                cur = c.execute("DELETE FROM %s WHERE tenant_id=?" % tbl, (name,))
                if cur.rowcount:
                    deleted[tbl] = cur.rowcount
            except Exception:
                continue
        c.execute("DELETE FROM tenants WHERE name=?", (name,))
    _audit(actor, "TENANT_DELETED",
           f"tenant={name} force={bool(force)} rows={deleted}")
    return {"ok": True, "name": name, "deleted_rows": deleted}
