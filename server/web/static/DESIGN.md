# CAKRA SIAGA — Modern Enterprise SecOps Design System

## Filosofi Desain
Konsol operasi pertahanan terintegrasi yang modern, ramah pengguna, dan berhirarki visual jelas. Menggantikan tampilan AI hyper-dark yang kaku menjadi antarmuka SOC profesional (selevel CrowdStrike/Datadog/GitHub Security).

## Hirarki Navigasi & Sub-Menu
Navigasi dikelompokkan secara logis ke dalam 3 menu utama dengan sub-menu dropdown:
1. **Operasi & Insiden**
   - Dashboard Utama (`/`)
   - Persetujuan Tindakan HITL (`/#actions`)
   - Laporan Keamanan & Audit (`/api/report`)
2. **Intelijen & Analisis**
   - 0-Day Radar (`/radar`)
   - Threat Hunting (`/hunting`)
   - Malware Sandbox (`/sandbox`)
   - AI SecOps Agents (`/agents`)
3. **Armada & Node**
   - Manajemen Fleet (`/fleet`)
   - SSH Web Terminal (`/terminal`)

## Desain Token & Visual
- **Palet Warna**: Deep Slate Navy (`#0b101b`), Elevated Surface (`#121a29`), Card Surface (`#162235`), Slate Border (`rgba(148, 163, 184, 0.12)`).
- **Aksen & Status**: Emas Garuda Amber (`#f59e0b`), Cyber Blue (`#3b82f6`), Emerald Ok (`#10b981`), Crimson Error (`#ef4444`), Sky Info (`#0ea5e9`), Purple AI (`#a855f7`).
- **Tipografi**: Human-friendly sans-serif (`Inter`, `system-ui`, `-apple-system`) untuk navigasi, judul, dan teks penjelasan; Monospace murni untuk data teknis (IP, SHA-256, CVE, port, dan timestamp).
- **Komponen**: KPI stats cards, pulsing live health badge, clean empty states, dan modal dialog frosted glass.
- **Integritas Logika**: Seluruh ID, event handler, endpoint API, dan skrip JavaScript asli dipertahankan tanpa modifikasi logika.
