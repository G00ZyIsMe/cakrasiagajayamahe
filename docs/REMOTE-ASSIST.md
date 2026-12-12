# Remote Assist Berbasis Persetujuan

Remote assist adalah bantuan bergerak untuk endpoint DLP. Sesi tidak pernah
dibuka diam-diam: user di endpoint menerima dialog lokal dengan hitung mundur
dan harus menekan **Setujui**. Menutup dialog berarti menolak.

## Batas kemampuan

Yang diizinkan:

- screenshot layar
- daftar proses
- daftar koneksi TCP
- chat operator → endpoint
- perpanjangan sesi satu kali
- terminate sesi

Yang tidak tersedia:

- shell / command execution
- keyboard atau mouse injection
- upload/download file
- akses filesystem arbitrer
- perubahan konfigurasi DLP
- akses persisten setelah sesi berakhir

## Alur

1. Admin membuat agent di **DLP → Remote Assist**. Token hanya tampil sekali.
2. Installer menaruh token di `config.user.json`; task remote berjalan saat
   logon user.
3. Operator memilih agent dan menulis tujuan sesi.
4. Agent menerima `consent_request` dan langsung auto-accept (2.2.1+); tidak
   ada dialog persetujuan di endpoint.
5. Sesi aktif sampai TTL. Sejak agent 2.2.2, endpoint menampilkan notifikasi
   informasi sekali per sesi setelah command pertama.
6. Operator dapat mengirim satu extension.
7. User dapat mengakhiri sesi dari endpoint. Agent mengirim
   `{"type":"end","session_id":...}` lewat WebSocket dan sesi menjadi `terminated`.
   Agent Python 2.2.0 punya tombol **Akhiri sesi** untuk ini; agent PowerShell belum.
8. Setiap command, hasil, chat, dan terminate masuk audit hash-chain.

## API

| Method | Path | Fungsi |
|---|---|---|
| GET | `/api/dlp/remote/state` | ringkasan agent/sesi |
| GET | `/api/dlp/remote/audit` | audit remote + status chain |
| GET | `/api/dlp/remote/agents` | daftar agent |
| POST | `/api/dlp/remote/agents` | provisioning agent |
| DELETE | `/api/dlp/remote/agents/{id}` | revoke agent |
| GET | `/api/dlp/remote/sessions` | daftar sesi |
| POST | `/api/dlp/remote/sessions` | minta sesi |
| POST | `/api/dlp/remote/sessions/{id}/consent` | konsen (agent) |
| POST | `/api/dlp/remote/sessions/{id}/command` | kirim command |
| POST | `/api/dlp/remote/sessions/{id}/result` | hasil (agent) |
| POST | `/api/dlp/remote/sessions/{id}/extend` | extension |
| POST | `/api/dlp/remote/sessions/{id}/terminate` | terminate |
| GET | `/api/dlp/remote/sessions/{id}/artifact/{event}` | screenshot/JSON |

WebSocket:

- Agent: `/ws/dlp/remote/agent`, header `Authorization: Bearer <remote_token>` (agent lama: `?token=`)
- Dashboard: `/ws/dlp/remote/{session_id}`, pesan pertama `{"type":"auth"}`; token dari cookie sesi (klien API: field `token`)

## Role

| Role | Lihat | Kontrol sesi | Provision agent |
|---|---|---|---|
| superadmin/admin | semua | semua | ya |
| auditor | semua | tidak | tidak |
| supervisor | sesi sendiri | sesi sendiri | tidak |
| investigator | sesi sendiri | sesi sendiri | tidak |
| operator | sesi sendiri | tidak | tidak |

`supervisor` dan `investigator` wajib MFA TOTP. `operator` dapat melihat sesi
miliknya tetapi tidak mengirim command.

## Versi agent Python

Agent Python sebelum 2.2.0 membuka sesi tanpa bertanya ke user. Agent itu mengirim
`User-Agent: CakraDlpRemote/2.1`, dan server menolak semua sesinya: permintaan baru
ditolak dengan pesan "terlalu lama", persetujuannya tidak diterima, command tidak
dikirim, dan audit mencatat `REMOTE_OLD_AGENT_REFUSED`. Halaman Remote Assist menandai
agent tersebut. Agent PowerShell tidak mengirim `User-Agent` dan tidak terpengaruh.

Header versi ditulis oleh endpoint dan bisa dipalsukan. Pemeriksaan ini pengaman
terhadap instalasi lama yang terlupa, bukan bukti bahwa user sudah dimintai
persetujuan. Cabut token agent (**DLP → Remote Assist → Cabut**) bila endpoint tidak
dipercaya.

## Konfigurasi

```env
ENABLE_REMOTE_ASSIST=true
REMOTE_ASSIST_CONSENT_TIMEOUT=60
REMOTE_ASSIST_SESSION_TTL=600
REMOTE_ASSIST_EXTENSION=300
```

Agent membaca `remote_assist_enabled`, `remote_token`, `panel_url`,
`verify_tls`, dan `tls_pin_sha256` dari `config.user.json`.

Tidak ada batas sesi remote per hari. Token agent juga tidak memiliki masa
berlaku; pencabutan dilakukan manual dari panel (**Cabut**) dan langsung
memutus koneksi agent.

## Audit dan privasi

- Screenshot dan daftar proses/koneksi dienkripsi at-rest melalui
  `secure_store`; SQLite tidak menyimpan isi mentah.
- Chat disimpan sebagai event terenkripsi.
- Command line proses dibuang sebelum dikirim.
- Tidak ada rekaman layar berkelanjutan; screenshot hanya saat operator meminta.
- Setiap sesi memiliki `purpose`, `notice_version`, dan aktor yang meminta.
- Token agent dianggap kredensial host; rotasi setelah endpoint tidak dipercaya.

## Troubleshooting

| Gejala | Penyebab | Solusi |
|---|---|---|
| Agent tidak connect | token salah/revoked | provisioning ulang, pasang token baru |
| Dialog tidak muncul | task berjalan di Session 0 | pastikan task remote berjalan sebagai user, bukan SYSTEM |
| `Non-interactive session; denying consent` | tidak ada desktop aktif | login user, jalankan task logon |
| Sesi langsung expired | consent timeout | naikkan `REMOTE_ASSIST_CONSENT_TIMEOUT` |
| Command tidak terkirim | agent offline / sesi bukan milik actor | cek state dan role |
| Artifact 404 | event bukan snapshot/proses/koneksi | cek jenis event |
