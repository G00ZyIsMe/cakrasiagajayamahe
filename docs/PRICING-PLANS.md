# CakraSiaga Feature Packaging

Matriks paket ini memisahkan fitur platform, layanan analis manusia, batas penggunaan,
dan tingkat dukungan agar klaim penjualan tetap sesuai dengan kemampuan produk.

## Core Features

| Core Features | Lite | Pro | Bundling |
|---|---:|---:|---:|
| AI-Assisted Triage | Yes | Yes | Yes |
| Automated Detection & Alerting | Yes, business-hours expectation | Yes, 24/7 automated | Yes |
| Human Analyst Monitoring | No | Optional add-on | Yes |
| Basic Security Summary | Yes | Yes | Yes |
| Scheduled Evidence-Based Monthly Report | No | Yes | Yes |
| Audited Monthly Report | No | No | Yes |
| EDR Basic | Yes | Yes | Yes |
| EDR Policy & Response Actions | Limited | Yes | Yes |
| SIEM Ingestion & Detection | Basic | Full | Full + custom |
| XDR Correlation | Summary | Full | Full + analyst investigation |
| SOAR Playbooks | Limited templates | Yes | Custom |
| HITL Approval | Basic | Advanced | Advanced + analyst escalation |
| Threat Intelligence | Basic | Advanced | Advanced + custom feeds |
| Threat Hunting | Template-based | Advanced | Scheduled analyst hunting |
| Credential Leak Radar | Yes | Yes | Yes |
| Zero Day Radar | Limited signal | Yes | Yes |
| IP Anomaly / UEBA | No | Planned / Yes after implementation | Yes after implementation |
| Static Malware Analysis | Limited | Priority | Priority + analyst interpretation |
| LeakIX Enrichment | Limited | Yes | Yes |
| Dedicated SOC Analyst Team | No | Add-on only | Yes |
| Endpoint Enrollment | Manual / basic | Managed enrollment | Assisted deployment |
| Endpoint Limit | 5–25 | 25–250 | Custom |
| Data Retention | 30 days | 90–365 days | Custom |
| User Seats | 2–3 operators | 5–15 operators | Custom |
| Support | Ticket / email, best effort | Priority support | Named technical contact |
| Platform SLA | No | Yes | Yes |
| Incident Response SLA | No | Optional service agreement | Yes, contract-defined |

## Paket Lite

**Posisi produk:** self-service security visibility untuk bisnis kecil.

**Nama komersial yang disarankan:**

> CakraSiaga Lite — Automated Security Visibility & Basic Response

Lite menyediakan visibilitas endpoint, deteksi dasar, AI-assisted triage, threat
intelligence dasar, dan response manual terbatas. Paket ini tidak menjanjikan
monitoring oleh analis manusia selama 24/7.

### Batasan Lite

- 5–25 endpoint.
- Retensi data 30 hari.
- 2–3 operator.
- Tidak ada response SLA insiden.
- Tidak ada dedicated SOC analyst.
- Laporan berupa **Basic Security Summary**, bukan audited report.

## Paket Pro

**Posisi produk:** continuous detection, investigation, dan response untuk perusahaan
dengan tim IT/security kecil.

**Nama komersial yang disarankan:**

> CakraSiaga Pro — Continuous Detection, Investigation & Response

Pro menyediakan monitoring otomatis 24/7, SIEM dan XDR yang lebih lengkap, EDR policy,
SOAR, HITL approval, threat hunting lanjutan, dan laporan terjadwal.


### Batasan Pro

- 25–250 endpoint.
- Retensi 90–365 hari.
- 5–15 operator.
- Priority support.
- Dedicated SOC analyst hanya sebagai add-on atau melalui Bundling.

## Paket Bundling

**Posisi produk:** managed SOC/MDR, platform, dan incident response service.

**Nama komersial yang disarankan:**

> CakraSiaga Bundling — Managed SOC, MDR & Incident Response

Bundling mencakup semua fitur Pro ditambah monitoring manusia, scheduled threat hunting,
analyst interpretation, assisted deployment, custom integration, dan SLA layanan.

### Komponen layanan Bundling

- Endpoint 100–1.000+ dengan custom sizing.
- Named technical contact atau dedicated analyst pod.
- Coverage SOC sesuai kontrak.
- P1/P2/P3 severity definition.
- Response time dan escalation SLA.
- Incident handling dan containment recommendation.
- Audited monthly report dengan evidence appendix.
- Executive report dan quarterly service review.
- Custom retention dan compliance mapping.
- Custom SOAR playbook dan integration engineering.

## Definisi Fitur

| Istilah | Definisi penjualan |
|---|---|
| AI-Assisted Triage | AI membantu merangkum evidence, memberi prioritas, dan merekomendasikan respons. Bukan pengganti analis manusia. |
| Automated Detection & Alerting | Sistem memproses telemetry dan mengirim alert tanpa menjanjikan review manusia. |
| Basic Security Summary | Ringkasan keamanan berkala tanpa klaim audit formal. |
| Audited Monthly Report | Laporan dengan evidence appendix, review analis, dan proses audit yang didefinisikan dalam kontrak. |
| Threat Hunting | Pencarian indikator atau pola ancaman menggunakan template, query, atau campaign analis. |
| Static Malware Analysis | Analisis file tanpa mengeksekusi malware. Jangan dipasarkan sebagai dynamic detonation bila tidak tersedia. |
| Dedicated SOC Analyst Team | Tim analis manusia dengan jadwal coverage, escalation path, dan SLA tertulis. |
| IP Anomaly / UEBA | Deteksi anomali perilaku atau IP. Gunakan istilah ini setelah modulnya benar-benar tersedia. |

## Fitur yang Tidak Boleh Diklaim Berlebihan

1. **Audited Monthly Report** tidak boleh dicantumkan di Lite tanpa scheduled report,
   evidence package, dan proses review yang terdokumentasi.
2. **Monitoring 24/7** pada Pro harus ditulis sebagai **24/7 automated detection and
   alerting**, bukan monitoring analis manusia.
3. **Third IP Detection** sebaiknya diganti menjadi **IP Anomaly Detection / UEBA**
   setelah fitur tersebut diimplementasikan dan diuji.
4. **Dedicated SOC** hanya dicantumkan pada Bundling bila benar-benar ada tim analis,
   jadwal coverage, escalation procedure, dan SLA.
5. **Zero Day Radar** adalah threat-intelligence signal, bukan jaminan menemukan semua
   zero-day.

## Rekomendasi Model Komersial

Gunakan kombinasi berikut, bukan hanya nama paket:

- biaya per endpoint aktif;
- batas retensi;
- batas ingest atau volume data;
- jumlah operator;
- jumlah response action;
- service fee untuk monitoring manusia;
- incident-response retainer untuk Bundling.

| Paket | Target endpoint | Retensi | Model layanan |
|---|---:|---:|---|
| Lite | 5–25 | 30 hari | Self-service |
| Pro | 25–250 | 90–365 hari | Platform subscription |
| Bundling | 100–1.000+ | Custom | Platform + managed SOC |
