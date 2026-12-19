# Remote Assist Berbasis Persetujuan

Remote assist adalah bantuan jarak jauh untuk endpoint DLP. Sesi tidak pernah
dibuka diam-diam. Admin memilih per peran operator salah satu dari dua mode:

- **Tanya dulu** (`ask`, bawaan untuk semua peran): user di endpoint menerima
  dialog dengan hitung mundur dan harus mengklik **Setujui**. Menutup dialog,
  waktu habis atau error berarti menolak.
- **Langsung** (`direct`): tanpa dialog. Agent memasang bar merah dengan nama
  operator dan tombol **Akhiri sesi** lebih dulu dan mengonfirmasinya ke server;
  baru setelah itu sesi aktif dan perintah pertama boleh dikirim. User juga
  melihat jendela pemberitahuan dengan operator dan alasan. Alasan wajib diisi.

Server menentukan mode saat sesi dibuat dan mengirimnya bersama permintaan.
Mode yang tidak dikenal atau kosong berarti `ask`. Agent tidak memutuskan sendiri
dan tidak ada pengaturan lokal yang mematikan dialog atau bar.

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
3. Operator memilih agent dan menulis tujuan sesi. Server mencatat peran operator
   dan mode yang berlaku untuk peran itu (`consent_mode`, `actor_role` di sesi).
4. Server mengirim `consent_request` dengan `mode`.
   - `ask`: agent menampilkan dialog. Klik **Setujui** memasang bar merah; setelah bar
     terlihat agent mengirim `{"type":"consent","decision":"accept","mode":"ask","indicator":true}`.
   - `direct`: agent memasang bar merah tanpa dialog; setelah bar terlihat agent
     mengirim `{"type":"consent","decision":"accept","mode":"direct","indicator":true}`.
     Server hanya mengaktifkan sesi direct bila `mode` dan `indicator` cocok; jawaban
     lain menolak sesi. Event sesi: `indicator_confirmed`, audit
     `REMOTE_SESSION_DIRECT_STARTED`.
5. Selama status belum `active` server menolak setiap command, jadi tidak ada
   snapshot atau frame sebelum persetujuan (ask) atau bar (direct). Agent juga
   menolak command untuk sesi yang tidak ia setujui atau yang barnya hilang.
6. Operator dapat mengirim satu extension.
7. User dapat mengakhiri sesi dari endpoint dengan tombol **Akhiri sesi**. Agent
   mengirim `{"type":"end","session_id":...}` lewat WebSocket dan sesi menjadi
   `terminated`.
8. Setiap command, hasil, chat, dan terminate masuk audit hash-chain, dengan
   `consent_mode`. Live view tidak dicatat per frame; frame pertama setiap sesi
   tercatat sebagai `REMOTE_COMMAND` (cmd `frame`).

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
| POST | `/api/dlp/remote/sessions/{id}/consent` | konsen (agent): `decision`, `user`, `mode`, `indicator` |
| GET | `/api/dlp/remote/consent-modes` | mode per peran, `can_edit`, versi agent minimum |
| PUT | `/api/dlp/remote/consent-modes` | ubah mode satu peran: `{"role":"supervisor","mode":"direct"}` (admin/superadmin) |
| POST | `/api/dlp/remote/sessions/{id}/command` | kirim command |
| POST | `/api/dlp/remote/sessions/{id}/result` | hasil (agent) |
| POST | `/api/dlp/remote/sessions/{id}/extend` | extension |
| POST | `/api/dlp/remote/sessions/{id}/terminate` | terminate |
| GET | `/api/dlp/remote/sessions/{id}/artifacts/{event}` | screenshot/JSON; `?download=1` sebagai lampiran (keduanya diaudit) |
| POST | `/api/dlp/remote/sessions/{id}/live/stop` | operator menutup Live Desktop: potongan live jadi rekaman |
| GET | `/api/dlp/remote/recordings` | sesi dengan rekaman dan snapshot, pemakaian disk (peran rekaman) |
| GET | `/api/dlp/remote/recordings/{id}/media` | video rekaman, mendukung HTTP Range (diaudit sekali per tontonan) |
| GET | `/api/dlp/remote/recordings/{id}/frames` | daftar frame untuk pemutar bila tidak ada video |
| GET | `/api/dlp/remote/recordings/{id}/frames/{n}` | satu frame |
| GET | `/api/dlp/remote/recordings/{id}/download` | unduh video, atau zip frame + `player.html` (diaudit) |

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

Rekaman (daftar, putar, unduh) hanya untuk peran di `REMOTE_RECORDING_ROLES`,
bawaan `superadmin,investigator` (investigator = analis keamanan). Admin, auditor,
supervisor dan operator tidak bisa membuka rekaman kecuali dimasukkan ke setting
itu. Non-superadmin hanya melihat rekaman tenant-nya sendiri; rekaman tenant lain
dijawab 404.

`supervisor` dan `investigator` wajib MFA TOTP. `operator` dapat melihat sesi
miliknya tetapi tidak mengirim command.

### Mode per peran

Disimpan di tabel `remote_consent_modes` per tenant. Hanya superadmin/admin yang
dapat mengubahnya (halaman Remote Assist, kartu **Mode Akses per Peran**, atau
`PUT /api/dlp/remote/consent-modes`). Setiap perubahan masuk audit
`REMOTE_CONSENT_MODE_CHANGED` dengan `old` dan `new`. Perubahan berlaku untuk sesi
baru; sesi yang sudah dibuat tetap memakai mode saat dibuat.

## Versi agent Python

Server menerima sesi hanya dari agent Python **2.3.0 atau lebih baru**, untuk kedua
mode. Agent 2.0.0 sampai 2.1.1 dan build 2.2.2 menerima sesi tanpa bertanya; 2.2.0
dan 2.2.1 belum mengenal mode langsung dan barnya. Agent mengirim
`User-Agent: CakraDlpRemote/<versi>`, dan untuk versi lama server menolak semuanya:
permintaan baru ditolak dengan pesan "terlalu lama", persetujuannya tidak diterima,
command tidak dikirim, dan audit mencatat `REMOTE_OLD_AGENT_REFUSED`. Halaman Remote
Assist menampilkan peringatan per agent dan menonaktifkan **Minta Sesi**.

**PC yang masih memakai 2.2.2 (atau versi lain sebelum 2.3.0) harus diperbarui dengan
`cakra-dlp-python-2.5.0.zip` sebelum remote assist bisa dipakai lagi.** DLP tetap
berjalan tanpa pembaruan; hanya remote yang tertutup.

Agent PowerShell tidak mengirim `User-Agent`; sesi `ask` darinya tetap diterima,
sesi `direct` tidak (agent itu tidak mengonfirmasi bar).

Header versi ditulis oleh endpoint dan bisa dipalsukan. Pemeriksaan ini pengaman
terhadap instalasi lama yang terlupa, bukan bukti bahwa user sudah dimintai
persetujuan. Cabut token agent (**DLP → Remote Assist → Cabut**) bila endpoint tidak
dipercaya.

## Rekaman Live Desktop (CAKRA-30)

Yang direkam: **hanya** frame yang diminta operator selama Live Desktop terbuka,
ditambah setiap snapshot yang ia klik (snapshot sudah tersimpan seperti biasa).
Tidak ada perekaman di luar Live Desktop. Rekaman hanya dibuat untuk sesi yang
aktif menurut aturan persetujuan (mode `ask`: user sudah klik Setujui; mode
`direct`: agent sudah mengonfirmasi bar merah) dan yang agent-nya sudah
memberi tahu user bahwa tampilan langsung direkam. Agent 2.5.0 menuliskannya di
dialog dan di pemberitahuan mode langsung, lalu mengirim `recording_notice=true`
saat menerima sesi. Sesi dari agent 2.3.0 tetap jalan, tetapi live view-nya tidak
direkam (event `recording_unavailable`).

Satu rekaman per potongan live. Potongan selesai saat operator menekan **Stop
Live**, saat tidak ada frame selama `REMOTE_RECORDING_IDLE_SECONDS` (agent putus,
browser ditutup), saat sesi berakhir, atau saat kuota penuh. Setelah itu server
membuat file yang bisa diputar:

- ada `ffmpeg` di server: video MP4 (H.264) atau WebM, 4 frame/detik
  (`REMOTE_RECORDING_FPS`), dibuat di thread terpisah dengan prioritas rendah;
- tidak ada `ffmpeg` (atau gagal): frame aslinya menjadi rekaman. Browser
  memutarnya frame per frame, unduhannya zip berisi gambar, `player.html` dan
  `info.json`.

Server tidak mewajibkan ffmpeg. Untuk video di Ubuntu: `apt install ffmpeg`.
Kartu **Rekaman Sesi** menampilkan format yang dipakai.

Server restart di tengah rekaman: saat start, rekaman yang belum selesai dibuat
dari isi disk (`stop_reason=server_restart`); record terakhir yang terpotong
dilewati.

Kecepatan live view: thread yang sudah menangani frame hanya menaruhnya di antrean
berbatas (24 frame / 48 MB). Enkripsi dan tulis disk ada di thread lain. Bila
antrean penuh, frame itu tidak disimpan (dihitung `dropped`); browser tidak pernah
menunggu disk. Rekaman yang gagal tidak menghentikan sesi.

Kuota: `REMOTE_RECORDING_QUOTA_MB` untuk semua isi `DATA_DIR/remote` (snapshot,
data proses dan rekaman), plus `REMOTE_RECORDING_MIN_FREE_MB` sisa disk minimum.
Peringatan tampil mulai `REMOTE_RECORDING_WARN_PERCENT`. Saat kuota atau disk
penuh, rekaman berhenti, operator melihat "■ rekaman berhenti: …" di Live Desktop
dan notifikasi merah, event `recording_stopped` dan audit
`REMOTE_RECORDING_STOPPED` tercatat, dan sesi tetap berjalan.

Audit: `REMOTE_RECORDING_STARTED`, `_STOPPED`, `_READY` (sistem),
`REMOTE_RECORDING_VIEWED` (sekali per tontonan; permintaan range dan frame dari
pemutar yang sama dalam 60 detik dihitung satu), `REMOTE_RECORDING_DOWNLOADED`
(setiap unduhan), `REMOTE_ARTIFACT_VIEWED`, `REMOTE_ARTIFACT_DOWNLOADED`.

Retensi: rekaman mengikuti `REMOTE_ARTIFACT_RETENTION_DAYS` (bawaan 180 hari,
demo 180). Sesi yang sudah berakhir lebih lama dari itu dihapus seluruh foldernya,
termasuk rekaman; baris rekaman ditandai `purged_at` dan unduhan menjawab 410.
Cadangkan sebelum itu lewat ekspor berkata sandi, lihat
[BACKUP-EKSPOR.md](BACKUP-EKSPOR.md) (CAKRA-31).

### Letak file

```
DATA_DIR/remote_store.key                  kunci enkripsi (32 byte, 0600)
DATA_DIR/garuda.db                         tabel remote_sessions, session_events, remote_recordings
DATA_DIR/remote/<session_id>/snap_*.enc    snapshot
DATA_DIR/remote/<session_id>/processes_*.enc, connections_*.enc, chat_*.enc
DATA_DIR/remote/<session_id>/rec_<id>.media    video (bila ffmpeg ada)
DATA_DIR/remote/<session_id>/rec_<id>.frames   frame asli (bila tanpa video, atau
                                               REMOTE_RECORDING_KEEP_FRAMES=true)
```

Semua file di `DATA_DIR/remote` terenkripsi (XSalsa20-Poly1305) dengan
`remote_store.key`. Tanpa kunci itu isinya tidak bisa dibaca; dengan kunci yang
salah atau file yang diubah, server menolak membukanya. `.frames` dan `.media`
terdiri dari blok yang masing-masing terenkripsi sendiri (frame per frame, video
per 1 MiB), sehingga video bisa diputar dan dilompati tanpa membuka seluruh file.

### Backup 3 bulanan

Yang dibackup: folder `DATA_DIR/remote/` (rekaman dan snapshot), database
`DATA_DIR/garuda.db` (siapa, kapan, alasan, audit), dan **terpisah**
`DATA_DIR/remote_store.key`. Simpan kunci di tempat lain dari data (mis. brankas
password atau media terpisah); backup data tanpa kunci tidak bisa dibuka, dan
data plus kunci di satu tempat sama dengan data terbuka.

```bash
# di server, sebagai user yang menjalankan panel
D=/opt/cakra-siaga-live/data      # sesuaikan DATA_DIR
T=$(date +%Y%m%d)
sqlite3 "$D/garuda.db" ".backup '/backup/cakra-db-$T.db'"   # salinan konsisten
tar -C "$D" -cf "/backup/cakra-remote-$T.tar" remote
sha256sum /backup/cakra-*-$T.* > "/backup/cakra-$T.sha256"
cp "$D/remote_store.key" /media/kunci-terpisah/remote_store-$T.key     # tempat lain
```

Retensi bawaan 180 hari lebih panjang dari satu siklus 3 bulan, jadi setiap file
ikut setidaknya satu backup sebelum dihapus. Restore: kembalikan `remote/`,
`garuda.db` dan `remote_store.key` ke `DATA_DIR` yang sama, lalu rekaman bisa
diputar lagi dari panel. Ekspor yang bisa dibuka tanpa server dibahas di CAKRA-31.

## Konfigurasi

```env
ENABLE_REMOTE_ASSIST=true
REMOTE_ASSIST_CONSENT_TIMEOUT=60
REMOTE_ASSIST_SESSION_TTL=600
REMOTE_ASSIST_EXTENSION=300
REMOTE_ARTIFACT_RETENTION_DAYS=180     # 0 = tidak pernah dihapus
# rekaman Live Desktop (CAKRA-30)
REMOTE_RECORDING=true                  # false = tidak merekam
REMOTE_RECORDING_ROLES=superadmin,investigator
REMOTE_RECORDING_QUOTA_MB=20480        # 0 = tanpa kuota
REMOTE_RECORDING_TENANT_QUOTA_PERCENT=50   # share of the quota one tenant may use once others record too
REMOTE_RECORDING_FFMPEG_MEM_MB=2048     # memory limit of the ffmpeg that builds the video
REMOTE_RECORDING_WARN_PERCENT=80
REMOTE_RECORDING_MIN_FREE_MB=1024
REMOTE_RECORDING_IDLE_SECONDS=12
REMOTE_RECORDING_FPS=4
REMOTE_RECORDING_FFMPEG=               # kosong = cari di PATH, off = tanpa video
REMOTE_RECORDING_KEEP_FRAMES=false
```

Agent membaca `remote_assist_enabled`, `remote_token`, `panel_url`,
`verify_tls`, dan `tls_pin_sha256` dari `config.user.json`.

Tidak ada batas sesi remote per hari. Token agent juga tidak memiliki masa
berlaku; pencabutan dilakukan manual dari panel (**Cabut**) dan langsung
memutus koneksi agent.

## Batas kepercayaan (CAKRA-40)

Server tidak bisa memaksa dialog persetujuan di PC karyawan. Mode `ask` atau
`direct`, jawaban `accept`, dan konfirmasi bahwa bar indikator tampil
(`indicator=true`) semuanya adalah **klaim agent**; server hanya memeriksa bahwa
klaim itu konsisten (sesi `direct` aktif hanya bila mode=direct dan indikator
dilaporkan, sesi `ask` menolak jawaban yang mengaku direct).

Akibatnya:

- Pemilik token agent, atau malware di PC itu, dapat memalsukan persetujuan:
  memanggil API consent langsung tanpa dialog. Token agent diperlakukan sebagai
  kredensial host (lihat "Audit dan privasi").
- Gerbang versi agent (`outdated_agent`) membaca User-Agent `CakraDlpRemote/...`.
  Klien tanpa User-Agent itu tidak terkena gerbang. Panel tidak dapat
  membuktikan versi agent; anggap sebagai petunjuk, bukan bukti.
- Nama persetujuan (`consent_by`) berasal dari agent: dipotong 64 karakter dan
  karakter kontrol dibuang, tetapi isinya tidak diverifikasi.
- Kontrol yang benar-benar mengikat ada di sisi server: role operator, audit
  chain, rekaman live view, dan pencabutan token.
- Rekaman dapat dilihat semua role yang diizinkan (`superadmin`, `investigator`)
  dalam tenant yang sama, bukan hanya operator pemilik sesi. Setiap akses tercatat
  (`REMOTE_RECORDING_VIEWED`).

## Audit dan privasi

- Screenshot dan daftar proses/koneksi dienkripsi at-rest melalui
  `secure_store`; SQLite tidak menyimpan isi mentah.
- Chat disimpan sebagai event terenkripsi.
- Command line proses dibuang sebelum dikirim.
- Tidak ada rekaman layar di luar Live Desktop; screenshot hanya saat operator
  meminta. Live Desktop direkam (lihat "Rekaman Live Desktop") dan user diberi tahu
  di dialog atau pemberitahuan agent 2.5.0.
- Setiap sesi memiliki `purpose`, `notice_version`, dan aktor yang meminta.
- Token agent dianggap kredensial host; rotasi setelah endpoint tidak dipercaya.

## Troubleshooting

| Gejala | Penyebab | Solusi |
|---|---|---|
| Agent tidak connect | token salah/revoked | provisioning ulang, pasang token baru |
| Dialog tidak muncul | task berjalan di Session 0 | pastikan task remote berjalan sebagai user, bukan SYSTEM |
| `Non-interactive session; denying consent` | tidak ada desktop aktif | login user, jalankan task logon |
| Sesi langsung expired | consent timeout | naikkan `REMOTE_ASSIST_CONSENT_TIMEOUT` |
| Mode langsung: sesi `denied` "tidak mengonfirmasi tanda sesi" | bar tidak bisa tampil (tidak ada desktop, tkinter hilang) atau agent lama | login user, pasang Python dengan tcl/tk, perbarui agent ke 2.3.0 |
| "terlalu lama ... 2.3.0" | agent Python sebelum 2.3.0 | pasang zip 2.5.0 |
| Live jalan tapi "tidak direkam: agent belum memberi tahu…" | agent 2.3.0 | pasang zip 2.5.0 |
| "rekaman berhenti: kuota rekaman penuh" | `DATA_DIR/remote` mencapai `REMOTE_RECORDING_QUOTA_MB` | backup lalu turunkan retensi, atau naikkan kuota |
| Rekaman berformat `frames`, bukan video | ffmpeg tidak ada di server | `apt install ffmpeg`, restart panel |
| Command tidak terkirim | agent offline / sesi bukan milik actor | cek state dan role |
| Artifact 404 | event bukan snapshot/proses/koneksi | cek jenis event |
