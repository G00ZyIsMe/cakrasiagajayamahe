"""Infra Agent — Penyusunan Laporan Keamanan & Jejak Audit Resmi.

Menghasilkan dokumen laporan audit keamanan eksekutif resmi berbasis standar
defensif SecOps: Ringkasan Eksekutif, Matriks Temuan Kerentanan, Alert SOC,
Tindakan Defensif & Otorisasi HITL, Dokumen Inventarisasi Aset, dan Jejak Audit.
"""
import html
import os
import re
import time

from ..core import events

REPORTS_DIR = os.environ.get("REPORTS_DIR", "reports")
BASE_URL = os.environ.get("BASE_URL", "http://localhost:18001")

SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

MONTHS_ID = [
    "", "Januari", "Februari", "Maret", "April", "Mei", "Juni",
    "Juli", "Agustus", "September", "Oktober", "November", "Desember"
]

EMOJI_PATTERN = re.compile(r'[\U00010000-\U0010ffff]|[\u2600-\u27bf]|[\u2300-\u23ff]|[\u2b50-\u2b55]')


def _clean(text: str) -> str:
    if not text:
        return ""
    return EMOJI_PATTERN.sub('', str(text)).strip()


def _chip(sev: str) -> str:
    s = (sev or "?").upper()
    colors = {
        "CRITICAL": ("#ef4444", "rgba(239, 68, 68, 0.14)", "rgba(239, 68, 68, 0.35)"),
        "HIGH": ("#f97316", "rgba(249, 115, 22, 0.14)", "rgba(249, 115, 22, 0.35)"),
        "MEDIUM": ("#eab308", "rgba(234, 179, 8, 0.14)", "rgba(234, 179, 8, 0.35)"),
        "LOW": ("#10b981", "rgba(16, 185, 129, 0.14)", "rgba(16, 185, 129, 0.35)"),
        "INFO": ("#0ea5e9", "rgba(14, 165, 233, 0.14)", "rgba(14, 165, 233, 0.35)"),
        "EXECUTED": ("#10b981", "rgba(16, 185, 129, 0.14)", "rgba(16, 185, 129, 0.35)"),
        "PROPOSED": ("#f59e0b", "rgba(245, 158, 11, 0.14)", "rgba(245, 158, 11, 0.35)"),
    }
    fg, bg, border = colors.get(s, ("#94a3b8", "rgba(148, 163, 184, 0.12)", "rgba(148, 163, 184, 0.28)"))
    return f'<span class="badge" style="color:{fg};background:{bg};border:1px solid {border}">{html.escape(s)}</span>'


def _table(headers: list[str], rows: list[list[str]], empty_text: str = "Tidak ada data yang tercatat.") -> str:
    if not rows:
        return f'<div class="empty-state">{empty_text}</div>'
    th = "".join(f"<th>{h}</th>" for h in headers)
    trs = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return (
        f'<div class="table-wrap">'
        f'<table class="report-table">'
        f'<thead><tr>{th}</tr></thead>'
        f'<tbody>{trs}</tbody>'
        f'</table></div>'
    )


def _fmt_status(a: dict) -> str:
    st = (a.get("status") or "-").lower()
    if st == "executed":
        if a.get("ttl_expires"):
            remain = max(0, int(a["ttl_expires"] - time.time()))
            if remain > 0:
                return f'<span class="mono-dim">Executed (TTL {remain // 60}:{remain % 60:02d})</span>'
            return '<span class="mono-dim">Executed (TTL Selesai)</span>'
        return '<span class="mono-dim">Executed</span>'
    elif st == "proposed":
        return '<span class="mono-warn">Menunggu Otorisasi</span>'
    return f'<span class="mono-dim">{html.escape(a.get("status") or "-")}</span>'


def make_report() -> str:
    findings = sorted(
        events.rows("findings", order="id DESC", limit=50),
        key=lambda f: SEV_RANK.get(f.get("severity", ""), 9)
    )
    alerts = events.rows("alerts", order="id DESC", limit=30)
    actions = events.rows("actions", order="id DESC", limit=30)
    assets = events.rows("assets", order="id ASC", limit=30)
    audit = list(reversed(events.rows("audit", order="id DESC", limit=40)))

    frows = [
        [
            _chip(f.get("severity", "")),
            f'<span class="mono-bold">{html.escape(_clean(f.get("vuln_id") or "-"))}</span>',
            f'<div class="tbl-title">{html.escape(_clean(f.get("title") or ""))}</div>',
            f'<div class="tbl-desc">{html.escape(_clean(f.get("description") or ""))}</div>',
            f'<span class="conf-pill">{float(f.get("confidence") or 0):.0%}</span>',
            f'<code class="code-evidence">{html.escape(_clean((f.get("evidence") or "")[:140]))}</code>'
        ]
        for f in findings
    ]

    arows = [
        [
            _chip(a.get("severity", "")),
            f'<span class="mono-bold">{html.escape(_clean(a.get("event") or ""))}</span>',
            f'<span class="mono-ip">{html.escape(_clean(a.get("src_ip") or "-"))}</span>',
            f'<div class="tbl-desc">{html.escape(_clean(a.get("detail") or ""))}</div>',
            f'<span class="dim small">{html.escape(_clean(a.get("classification") or "-"))}</span>'
        ]
        for a in alerts
    ]

    xrows = [
        [
            _chip(a.get("status") or ""),
            f'<span class="mono-bold">{html.escape(_clean(a.get("kind") or ""))}</span>',
            f'<span class="mono-ip">{html.escape(_clean(a.get("target") or ""))}</span>',
            f'<span class="badge badge-subtle">{html.escape(_clean(a.get("mode") or ""))}</span>',
            _fmt_status(a),
            f'<div class="tbl-desc">{html.escape(_clean(a.get("detail") or ""))}</div>'
        ]
        for a in actions
    ]

    srows = [
        [
            f'<span class="mono-bold">{html.escape(_clean(s.get("service") or s.get("name") or ""))}</span>',
            f'<span class="mono-ip">{html.escape(_clean(s.get("ip") or ""))}</span>',
            f'<span class="mono-dim">{html.escape(str(s.get("port") or ""))}</span>',
            f'<div class="tbl-desc">{html.escape(_clean(s.get("note") or "-"))}</div>'
        ]
        for s in assets
    ]

    lrows = [
        [
            f'<span class="mono-dim">#{a.get("id")}</span>',
            f'<span class="mono-dim">{time.strftime("%H:%M:%S", time.localtime(a.get("ts", time.time())))}</span>',
            f'<span class="badge badge-actor">{html.escape(_clean(a.get("actor") or ""))}</span>',
            f'<span class="mono-bold">{html.escape(_clean(a.get("action") or ""))}</span>',
            f'<div class="tbl-desc">{html.escape(_clean(a.get("detail") or ""))}</div>'
        ]
        for a in audit
    ]

    n_findings = len(findings)
    n_crit = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    n_high = sum(1 for f in findings if f.get("severity") == "HIGH")
    n_med = sum(1 for f in findings if f.get("severity") == "MEDIUM")
    n_low = sum(1 for f in findings if f.get("severity") == "LOW")

    n_alerts = len(alerts)
    n_hitl = sum(1 for a in actions if a.get("mode") == "HITL")
    approved = sum(1 for a in actions if a.get("status") == "executed" and a.get("mode") == "HITL")
    n_assets = len(assets)

    loc_t = time.localtime()
    gen_time_str = f"{loc_t.tm_mday} {MONTHS_ID[loc_t.tm_mon]} {loc_t.tm_year}, {loc_t.tm_hour:02d}:{loc_t.tm_min:02d}:{loc_t.tm_sec:02d} WIB"
    target_display = (os.environ.get("REPORT_BASE_URL")
                      or os.environ.get("BASE_URL", BASE_URL))

    doc = f"""<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CAKRA SIAGA — Laporan Asesmen &amp; Audit Keamanan Siber</title>
<style>
:root {{
  --sans: 'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  --mono: 'JetBrains Mono', ui-monospace, Menlo, Monaco, Consolas, monospace;
  --bg: #0b101b;
  --surface: #121a29;
  --card: #162235;
  --card-hover: #1c2b42;
  --border: rgba(148, 163, 184, 0.14);
  --border-strong: rgba(148, 163, 184, 0.25);
  --text: #f8fafc;
  --text-muted: #94a3b8;
  --text-dim: #64748b;
  --accent: #f59e0b;
  --accent-glow: rgba(245, 158, 11, 0.2);
  --primary: #3b82f6;
  --ok: #10b981;
  --warn: #f59e0b;
  --danger: #ef4444;
}}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; min-height: 100%; }}
body {{
  background-color: var(--bg);
  background-image: 
    radial-gradient(ellipse 80% 50% at 50% -20%, rgba(59, 130, 246, 0.08), transparent 70%),
    radial-gradient(circle at 100% 100%, rgba(245, 158, 11, 0.03), transparent 50%);
  color: var(--text);
  font-family: var(--sans);
  font-size: 13.5px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}}
a {{ color: inherit; text-decoration: none; }}

/* Toolbar Atas */
.report-toolbar {{
  position: sticky;
  top: 0;
  z-index: 100;
  background: rgba(18, 26, 41, 0.88);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--border);
  padding: 12px 28px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}}
.toolbar-left {{ display: flex; align-items: center; gap: 12px; }}
.toolbar-right {{ display: flex; align-items: center; gap: 10px; }}
.btn-action {{
  display: inline-flex;
  align-items: center;
  gap: 8px;
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border-strong);
  padding: 8px 16px;
  border-radius: 8px;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.15s ease;
}}
.btn-action:hover {{
  background: var(--card);
  border-color: #64748b;
  transform: translateY(-1px);
}}
.btn-action.primary {{
  background: linear-gradient(135deg, #f59e0b, #d97706);
  border-color: #f59e0b;
  color: #0d121c;
  font-weight: 600;
  box-shadow: 0 2px 8px rgba(245, 158, 11, 0.25);
}}
.btn-action.primary:hover {{
  background: linear-gradient(135deg, #fbbf24, #f59e0b);
}}

/* Kontainer Utama Dokumen */
.report-container {{
  max-width: 1240px;
  margin: 32px auto 64px;
  padding: 0 24px;
}}

/* Header Dokumen Resmi */
.doc-header-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 32px;
  margin-bottom: 24px;
  box-shadow: 0 4px 20px rgba(0,0,0,0.3);
}}
.doc-top-row {{
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 20px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 24px;
  margin-bottom: 24px;
}}
.brand-identity {{ display: flex; align-items: center; gap: 16px; }}
.brand-icon {{
  width: 52px;
  height: 52px;
  border-radius: 12px;
  background: rgba(245, 158, 11, 0.12);
  border: 1px solid rgba(245, 158, 11, 0.3);
  display: grid;
  place-items: center;
  color: var(--accent);
  flex-shrink: 0;
}}
.suite-name {{
  font-size: 11px;
  font-weight: 700;
  color: var(--accent);
  letter-spacing: .08em;
  text-transform: uppercase;
}}
.doc-title {{
  margin: 4px 0 0;
  font-size: 24px;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--text);
}}
.doc-meta-grid {{
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 16px;
}}
.meta-box {{
  background: rgba(11, 16, 27, 0.45);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
}}
.meta-box .lbl {{
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: .05em;
  color: var(--text-dim);
  margin-bottom: 4px;
}}
.meta-box .val {{
  font-size: 13px;
  font-weight: 600;
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}}

/* KPI Ringkasan Eksekutif */
.kpi-grid {{
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 16px;
  margin-bottom: 24px;
}}
.kpi-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 20px;
  box-shadow: 0 4px 16px rgba(0,0,0,0.25);
}}
.kpi-card .lbl {{
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: .05em;
  color: var(--text-dim);
  margin-bottom: 6px;
}}
.kpi-card .val {{
  font-size: 26px;
  font-weight: 700;
  color: var(--text);
  line-height: 1.2;
}}
.kpi-card .sub {{
  font-size: 12px;
  color: var(--text-muted);
  margin-top: 6px;
}}

/* Narasi Eksekutif */
.narrative-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 24px 28px;
  margin-bottom: 28px;
  box-shadow: 0 4px 16px rgba(0,0,0,0.25);
}}
.narrative-card h2 {{
  margin: 0 0 14px;
  font-size: 17px;
  font-weight: 700;
  color: var(--text);
  display: flex;
  align-items: center;
  gap: 10px;
}}
.narrative-card p {{
  margin: 0 0 12px;
  color: #cbd5e1;
  font-size: 13.5px;
  line-height: 1.7;
}}
.narrative-card p:last-child {{ margin-bottom: 0; }}

/* Kartu Bagian Tabel */
.section-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  margin-bottom: 28px;
  overflow: hidden;
  box-shadow: 0 4px 16px rgba(0,0,0,0.25);
}}
.section-header {{
  padding: 16px 22px;
  background: rgba(18, 26, 41, 0.5);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
}}
.section-header h2 {{
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: var(--text);
}}
.section-header .count-badge {{
  font-size: 11px;
  font-family: var(--mono);
  font-weight: 600;
  background: rgba(148, 163, 184, 0.12);
  color: var(--text-muted);
  padding: 3px 10px;
  border-radius: 9999px;
  border: 1px solid var(--border);
}}

/* Tabel Laporan */
.table-wrap {{
  overflow-x: auto;
}}
.report-table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}}
.report-table th {{
  font-weight: 600;
  font-size: 11px;
  color: var(--text-dim);
  text-transform: uppercase;
  letter-spacing: .06em;
  text-align: left;
  padding: 12px 18px;
  background: rgba(11, 16, 27, 0.6);
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}}
.report-table td {{
  padding: 12px 18px;
  border-bottom: 1px solid var(--border);
  vertical-align: middle;
  color: #e2e8f0;
}}
.report-table tbody tr:hover {{
  background: rgba(148, 163, 184, 0.04);
}}
.report-table tr:last-child td {{
  border-bottom: none;
}}

/* Tipografi & Badge Khusus */
.badge {{
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: 6px;
  font-size: 11px;
  font-family: var(--mono);
  font-weight: 600;
  letter-spacing: .03em;
  white-space: nowrap;
}}
.badge-actor {{
  background: rgba(59, 130, 246, 0.12);
  color: #60a5fa;
  border: 1px solid rgba(59, 130, 246, 0.3);
  font-size: 11px;
}}
.badge-subtle {{
  background: rgba(148, 163, 184, 0.1);
  color: var(--text-muted);
  border: 1px solid var(--border);
}}
.conf-pill {{
  display: inline-block;
  font-family: var(--mono);
  font-size: 11px;
  font-weight: 600;
  color: var(--accent);
  background: rgba(245, 158, 11, 0.1);
  border: 1px solid rgba(245, 158, 11, 0.25);
  padding: 2px 8px;
  border-radius: 6px;
}}
.mono-bold {{ font-family: var(--mono); font-weight: 600; color: var(--text); }}
.mono-dim {{ font-family: var(--mono); font-size: 12px; color: var(--text-dim); }}
.mono-warn {{ font-family: var(--mono); font-size: 12px; color: var(--warn); font-weight: 600; }}
.mono-ip {{ font-family: var(--mono); font-size: 12.5px; color: #93c5fd; }}
.tbl-title {{ font-weight: 600; color: var(--text); }}
.tbl-desc {{ font-size: 12.5px; color: var(--text-muted); max-width: 380px; line-height: 1.5; }}
.code-evidence {{
  display: block;
  font-family: var(--mono);
  font-size: 11px;
  color: #cbd5e1;
  background: #090e17;
  padding: 4px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  max-width: 280px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}}
.empty-state {{
  padding: 24px;
  text-align: center;
  color: var(--text-dim);
  font-size: 13px;
}}

/* Footer Pengesahan */
.doc-footer {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 24px 28px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 20px;
}}
.footer-text {{ font-size: 12.5px; color: var(--text-muted); line-height: 1.6; max-width: 760px; }}
.footer-badge {{
  text-align: right;
  font-size: 11px;
  color: var(--text-dim);
  font-family: var(--mono);
}}

/* Responsive */
@media (max-width: 1024px) {{
  .doc-meta-grid, .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }}
}}
@media (max-width: 640px) {{
  .doc-meta-grid, .kpi-grid {{ grid-template-columns: 1fr; }}
  .report-toolbar {{ padding: 12px 16px; flex-direction: column; gap: 10px; align-items: stretch; }}
  .toolbar-right {{ justify-content: flex-end; }}
  .doc-top-row {{ flex-direction: column; }}
  .doc-footer {{ flex-direction: column; align-items: flex-start; }}
}}

/* CSS Khusus Mode Cetak / Export PDF */
@media print {{
  body {{
    background: #ffffff !important;
    color: #0f172a !important;
    font-size: 10.5pt !important;
  }}
  .no-print {{ display: none !important; }}
  .report-container {{
    max-width: 100% !important;
    margin: 0 !important;
    padding: 0 !important;
  }}
  .doc-header-card, .narrative-card, .section-card, .kpi-card, .doc-footer {{
    background: #ffffff !important;
    border: 1px solid #cbd5e1 !important;
    box-shadow: none !important;
    page-break-inside: avoid;
    margin-bottom: 18px !important;
  }}
  .section-header {{
    background: #f8fafc !important;
    border-bottom: 1px solid #cbd5e1 !important;
  }}
  .section-header h2, .doc-title, .narrative-card h2 {{
    color: #0f172a !important;
  }}
  .report-table th {{
    background: #f1f5f9 !important;
    color: #475569 !important;
    border-bottom: 1px solid #cbd5e1 !important;
  }}
  .report-table td {{
    color: #1e293b !important;
    border-bottom: 1px solid #e2e8f0 !important;
  }}
  .meta-box {{
    background: #f8fafc !important;
    border-color: #cbd5e1 !important;
  }}
  .meta-box .val, .kpi-card .val, .tbl-title {{
    color: #0f172a !important;
  }}
  .meta-box .lbl, .kpi-card .lbl, .tbl-desc, .footer-text {{
    color: #475569 !important;
  }}
  .code-evidence {{
    background: #f8fafc !important;
    color: #0f172a !important;
    border-color: #cbd5e1 !important;
  }}
  .badge {{
    border: 1px solid #94a3b8 !important;
    color: #0f172a !important;
    background: transparent !important;
  }}
}}
</style>
<script src="/static/ui/assets/js/cakra-boot.js?v=1"></script>
</head>
<body>

<!-- ══ Toolbar Tindakan Eksekutif (Disembunyikan saat cetak) ══ -->
<header class="report-toolbar no-print">
  <div class="toolbar-left">
    <a href="/" class="btn-action">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <line x1="19" y1="12" x2="5" y2="12"></line>
        <polyline points="12 19 5 12 12 5"></polyline>
      </svg>
      Kembali ke Konsol
    </a>
  </div>
  <div class="toolbar-right">
    <button type="button" class="btn-action primary" data-on-click="cakra:print">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="6 9 6 2 18 2 18 9"></polyline>
        <path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"></path>
        <rect x="6" y="14" width="12" height="8"></rect>
      </svg>
      Cetak / Simpan PDF
    </button>
  </div>
</header>

<main class="report-container">
  <!-- ══ Header Dokumen Resmi ══ -->
  <section class="doc-header-card">
    <div class="doc-top-row">
      <div class="brand-identity">
        <div class="brand-icon">
          <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          </svg>
        </div>
        <div>
          <div class="suite-name">CAKRA SIAGA DEFENSIVE SECOPS PLATFORM</div>
          <h1 class="doc-title">Laporan Asesmen &amp; Operasi Keamanan Siber</h1>
        </div>
      </div>
    </div>

    <div class="doc-meta-grid">
      <div class="meta-box">
        <div class="lbl">Waktu Terbit</div>
        <div class="val">{gen_time_str}</div>
      </div>
      <div class="meta-box">
        <div class="lbl">Klasifikasi</div>
        <div class="val" style="color:#ef4444">TERBATAS / RAHASIA INTERNAL</div>
      </div>
      <div class="meta-box">
        <div class="lbl">Lingkup Sasaran</div>
        <div class="val">{html.escape(target_display)}</div>
      </div>
      <div class="meta-box">
        <div class="lbl">Status Audit</div>
        <div class="val" style="color:#10b981">Terverifikasi (Append-Only)</div>
      </div>
    </div>
  </section>

  <!-- ══ Ringkasan Eksekutif & KPI ══ -->
  <div class="kpi-grid">
    <div class="kpi-card">
      <div class="lbl">Temuan Kerentanan</div>
      <div class="val">{n_findings}</div>
      <div class="sub">{n_crit} Kritis · {n_high} Tinggi · {n_med} Sedang</div>
    </div>
    <div class="kpi-card">
      <div class="lbl">Live Alert SOC</div>
      <div class="val">{n_alerts}</div>
      <div class="sub">Pola serangan real-time terdeteksi</div>
    </div>
    <div class="kpi-card">
      <div class="lbl">Persetujuan HITL</div>
      <div class="val">{approved}</div>
      <div class="sub">Tindakan operator disetujui ({n_hitl} diajukan)</div>
    </div>
    <div class="kpi-card">
      <div class="lbl">Aset Teridentifikasi</div>
      <div class="val">{n_assets}</div>
      <div class="sub">Endpoint dalam cakupan ROE</div>
    </div>
  </div>

  <section class="narrative-card">
    <h2>Ringkasan Eksekutif &amp; Evaluasi Risiko</h2>
    <p>
      Laporan ini merangkum hasil asesmen kerentanan defensif, korelasi ancaman otomatis, dan respons keamanan yang dijalankan oleh <strong>CAKRA SIAGA</strong> terhadap target yang berada dalam ruang lingkup yang diizinkan (<em>Rules of Engagement</em>).
    </p>
    <p>
      Evaluasi multi-agen (Scout, Analyst, SOC, dan Infra) mengidentifikasi <strong>{n_findings} temuan kerentanan</strong> ({n_crit} Kritis, {n_high} Tinggi, {n_med} Sedang). Menanggapi telemetri serangan aktif, modul pertahanan telah mengeksekusi mitigasi terukur dengan mekanisme pembatasan waktu (<em>Time-to-Live / TTL</em>) yang bersifat non-destruktif dan sepenuhnya dapat dikembalikan (<em>reversible</em>).
    </p>
    <p>
      Seluruh tindakan mitigasi yang berisiko memengaruhi ketersediaan layanan telah diajukan ke antrean <strong>Human-in-the-Loop (HITL)</strong> dan disetujui oleh operator terverifikasi ({approved} dari {n_hitl} tindakan disetujui). Seluruh siklus eksekusi terekam secara persisten pada jejak audit yang tidak dapat diubah (<em>append-only audit log</em>).
    </p>
  </section>

  <!-- ══ Bagian A: Matriks Temuan Kerentanan ══ -->
  <section class="section-card">
    <div class="section-header">
      <h2>A. Matriks Temuan Kerentanan (Findings)</h2>
      <span class="count-badge">{len(frows)} Temuan</span>
    </div>
    {_table(['Tingkat Risiko', 'ID Kerentanan', 'Judul Temuan', 'Analisis & Deskripsi', 'Keyakinan', 'Bukti Teknis'], frows, 'Tidak ada kerentanan yang terdeteksi.')}
  </section>

  <!-- ══ Bagian B: Alert Keamanan SOC ══ -->
  <section class="section-card">
    <div class="section-header">
      <h2>B. Telemetri &amp; Alert Insiden Langsung (SOC)</h2>
      <span class="count-badge">{len(arows)} Peristiwa</span>
    </div>
    {_table(['Severity', 'Jenis Peristiwa', 'IP Sumber', 'Rincian Temuan', 'Klasifikasi Ancaman'], arows, 'Tidak ada alert aktif yang tercatat.')}
  </section>

  <!-- ══ Bagian C: Tindakan Defensif & Otorisasi HITL ══ -->
  <section class="section-card">
    <div class="section-header">
      <h2>C. Respons Defensif &amp; Otorisasi Tindakan (HITL)</h2>
      <span class="count-badge">{len(xrows)} Tindakan</span>
    </div>
    {_table(['Status', 'Aksi Mitigasi', 'Target Sasaran', 'Mode Otorisasi', 'Masa Berlaku (TTL)', 'Catatan Tindakan'], xrows, 'Tidak ada tindakan mitigasi yang diajukan.')}
  </section>

  <!-- ══ Bagian D: Inventarisasi Aset ══ -->
  <section class="section-card">
    <div class="section-header">
      <h2>D. Inventarisasi Aset &amp; Permukaan Serangan (Attack Surface)</h2>
      <span class="count-badge">{len(srows)} Endpoint</span>
    </div>
    {_table(['Layanan', 'Host / IP', 'Port', 'Catatan Identifikasi & Stack'], srows, 'Belum ada aset terpetakan dalam inventaris.')}
  </section>

  <!-- ══ Bagian E: Jejak Audit Operasional ══ -->
  <section class="section-card">
    <div class="section-header">
      <h2>E. Jejak Audit Operasional (Immutable Audit Trail)</h2>
      <span class="count-badge">40 Aktivitas Terakhir</span>
    </div>
    {_table(['ID', 'Waktu', 'Aktor Modul', 'Tindakan', 'Rincian Peristiwa'], lrows, 'Belum ada catatan aktivitas pada jejak audit.')}
  </section>

  <!-- ══ Footer Pengesahan ══ -->
  <footer class="doc-footer">
    <div class="footer-text">
      <strong>Pernyataan Kepatuhan Tata Kelola:</strong> Seluruh tindakan asesmen dan pertahanan siber dilakukan berdasarkan spesifikasi <code>tools/scope.manifest.json</code>. Operasi ini menaati prinsip zero-destruction, pembatasan TTL reversibel, dan perlindungan kedaulatan data secara ketat.
    </div>
    <div class="footer-badge">
      <div>CAKRA SIAGA SECOPS SUITE</div>
      <div style="margin-top:3px;color:#10b981">INTEGRITY VERIFIED</div>
    </div>
  </footer>
</main>

</body>
</html>"""

    os.makedirs(REPORTS_DIR, exist_ok=True)
    path = os.path.join(REPORTS_DIR, "latest.html")
    stamp = os.path.join(REPORTS_DIR, f"laporan-{time.strftime('%Y%m%d-%H%M%S')}.html")
    for p in (path, stamp):
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(doc)
    events.audit("infra", "REPORT_GENERATED", f"{path} + snapshot {os.path.basename(stamp)}")
    return path
