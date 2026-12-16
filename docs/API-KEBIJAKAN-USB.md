# API Kebijakan USB (CAKRA-63)

Web milik klien menjadi titik kelola. Sistem lain memanggil REST API panel Cakra
Siaga untuk membaca kebijakan USB dan menyalakan atau mematikannya. Agen PC menarik
kebijakan bersama konfigurasi (GET `/api/dlp/agent/config`) dan menerapkannya.

Contoh alur: kebijakan `usb-block-all` aktif, tidak ada file yang boleh disalin ke
flashdisk di PC mana pun. Petugas perlu memindahkan file: web klien memanggil
`disable`, menunggu PC menarik konfigurasi (sekitar satu menit), file dipindah, lalu
web klien memanggil `enable` lagi. Setiap panggilan tercatat di audit.

## Kebijakan

Satu kebijakan = satu aturan untuk media lepas (USB):

| Kolom | Isi |
|---|---|
| `policy_id` | id tetap, dipakai di URL (mis. `usb-block-all`) |
| `action` | `block` (tidak ada file yang boleh ditulis ke USB) atau `allow` (pengecualian) |
| `scope` | `tenant` (semua PC), `unit` (satu departemen), `host` (satu PC) |
| `enabled` | `true` aktif, `false` mati |

Di satu PC, kebijakan aktif yang paling khusus menang: PC, lalu departemen, lalu
tenant. Jadi "USB boleh di PC-KEU-07 saja" = kebijakan `allow` untuk PC itu,
sementara `block` seluruh tenant tetap aktif.

Kebijakan dibuat dan dihapus di panel: **Pengaturan > Kontrol USB**. PC dimasukkan ke
departemen di kartu "PC dan departemen" pada tab yang sama (token agen tidak membawa
departemen). API hanya membaca dan menyalakan atau mematikan.

## Kunci API

Dibuat oleh admin tenant di **Pengaturan > Kontrol USB > Kunci API**:

- kunci (`cks_…`) tampil **sekali**; server hanya menyimpan hash SHA-256;
- izin: `policy:read` (baca), `policy:write` (nyalakan/matikan, termasuk baca);
- batas per menit per kunci (bawaan 60, 1–600); lebih dari itu dijawab `429` dengan
  header `Retry-After`;
- satu kunci = satu tenant; kebijakan tenant lain tidak terlihat (`404`);
- dicabut di tempat yang sama; sejak itu dijawab `401`.

Kunci dikirim di header `X-Cakra-Api-Key`. Kunci salah berulang dari satu alamat IP
diblokir sementara (`429`).

## Endpoint

| Metode | Path | Izin |
|---|---|---|
| GET | `/api/v1/policies` | `policy:read` |
| GET | `/api/v1/policies/{policy_id}` | `policy:read` |
| POST | `/api/v1/policies/{policy_id}/enable` | `policy:write` |
| POST | `/api/v1/policies/{policy_id}/disable` | `policy:write` |

Body `enable`/`disable` boleh kosong atau `{"reason": "..."}` (maks. 200 karakter,
masuk ke audit). Memanggil `disable` pada kebijakan yang sudah mati tidak mengubah
apa pun (`"changed": false`).

Kode jawaban: `200` berhasil, `400` isian salah, `401` kunci salah atau dicabut,
`403` kunci tanpa izin, `404` kebijakan tidak ada (di tenant kunci itu), `429`
terlalu sering.

### Contoh curl

```bash
PANEL=https://panel.contoh.id
KEY=cks_xxxxxxxxxxxxxxxxxxxxxxxx   # simpan di vault/env sistem pemanggil, bukan di kode

# daftar kebijakan
curl -sS -H "X-Cakra-Api-Key: $KEY" "$PANEL/api/v1/policies"

# satu kebijakan, termasuk PC yang dicakup dan laporan agennya
curl -sS -H "X-Cakra-Api-Key: $KEY" "$PANEL/api/v1/policies/usb-block-all"

# matikan blokir USB untuk memindahkan file
curl -sS -X POST -H "X-Cakra-Api-Key: $KEY" -H "Content-Type: application/json" \
     -d '{"reason":"tiket SAT-12: salin laporan bulanan"}' \
     "$PANEL/api/v1/policies/usb-block-all/disable"

# nyalakan lagi
curl -sS -X POST -H "X-Cakra-Api-Key: $KEY" "$PANEL/api/v1/policies/usb-block-all/enable"
```

Contoh jawaban `GET /api/v1/policies`:

```json
{"ok": true, "tenant": "default", "version": 7,
 "policies": [{"policy_id": "usb-block-all", "name": "Blokir semua USB",
               "action": "block", "scope": "tenant", "scope_ref": "", "enabled": true,
               "priority": 30, "updated_by": "apikey:3:Web Satlinta",
               "updated_at": 1797347382.05, "reason": "", "created_by": "admin",
               "created_at": 1797340000.0}]}
```

Contoh jawaban `disable`:

```json
{"ok": true, "changed": true, "version": 8,
 "policy": {"policy_id": "usb-block-all", "enabled": false, "...": "..."}}
```

`version` adalah nomor set kebijakan tenant; naik setiap ada perubahan. Di
`GET /api/v1/policies/{id}`, `policy.hosts[]` berisi PC yang dicakup dengan
`set_version`, `usb_state` (`blocked`, `allowed`, `none`, `error`) dan `applied`
(`true` bila PC sudah menjalankan versi terbaru). Pemanggil bisa menunggu sampai
`applied` sebelum memberi tahu petugas bahwa USB sudah terbuka.

## Audit

- Setiap perubahan (dari panel atau API) masuk ke rantai audit
  (`DLP_DEVICE_POLICY_CREATE`, `DLP_DEVICE_POLICY_TOGGLE`, `DLP_DEVICE_POLICY_DELETE`,
  `DLP_DEVICE_HOST_UNIT`) dengan pelaku (`apikey:<id>:<nama>` atau nama pengguna),
  `key_id`, nilai sebelum dan sesudah, alasan, dan versi set.
- Panggilan yang ditolak (mis. `policy_id` tidak ada) tercatat sebagai
  `DLP_DEVICE_POLICY_TOGGLE_REFUSED`.
- Pembacaan lewat API tercatat di log akses audit.
- Membuat dan mencabut kunci: `API_KEY_CREATE`, `API_KEY_REVOKE`.
- Riwayat ringkas juga tampil di **Pengaturan > Kontrol USB > Riwayat perubahan USB**.

## Pengiriman ke agen (`policy_set`)

GET `/api/dlp/agent/config` membawa kunci baru `policy_set` bila tenant punya
kebijakan USB (pernah dibuat). Agen sampai 2.6.x mengabaikannya; kebijakan CAKRA-35
(`policy_payload`, `policy_signature`, …) dan daftar `prevent_destinations` tetap
sama.

```json
"policy_set": {
  "schema": 1, "version": 8, "alg": "RS256",
  "tenant": "default", "host": "PC-KEU-01", "issued_at": 1797347400,
  "policies": [{
    "policy_id": "usb-block-all", "name": "Blokir semua USB", "version": 8,
    "priority": 31, "match": {"vector": ["removable"]}, "action": "block",
    "device_control": {"removable": "block_write"},
    "scope": {"kind": "tenant", "tenant": "default"}
  }],
  "signature": "<base64>",
  "signature_v2": "<base64>",
  "pubkey": {"n": "<base64>", "e": "<base64>"},
  "key_sha256": "<sha256 hex, sama dengan policy_key_sha256 / -PolicyKeyPin>"
}
```

- Isinya hanya kebijakan **aktif** yang berlaku untuk PC yang menarik (dari token
  per PC, CAKRA-53). Semua mati = `policies: []`, tetap bertanda tangan, versi naik:
  itu tanda bagi agen untuk membuka USB lagi.
- Tanda tangan: RS256 (PKCS#1 v1.5, SHA-256) atas JSON kanonik
  `{"policies": [...], "version": n}` (`sort_keys`, pemisah `,` `:`, UTF-8), dengan
  kunci server yang sama seperti kebijakan CAKRA-35 dan playbook. Format ini persis
  yang diperiksa `verify_policy_set` di `policy_engine.py` agen 2.7.0.
- `signature_v2` (CAKRA-71): RS256 dengan kunci yang sama atas JSON kanonik
  `{"schema", "version", "tenant", "host", "policies", "key_sha256"}`. Tanda tangan v1
  tidak menutup tenant dan host, jadi set satu PC bisa diputar ulang ke PC lain. Agen
  2.8.1 ke atas **wajib** `signature_v2` (tanpa itu set ditolak dan keadaan USB tetap);
  agen 2.8.0 masih memeriksa `signature`. Perbarui panel sebelum agen 2.8.1.
- `priority`: PC 10/11, departemen 20/21, tenant 30/31 (`allow` lebih dulu dari
  `block` di cakupan yang sama). Angka kecil menang.

Agen 2.7.0 melapor balik pada setiap config pull:

| Header | Isi |
|---|---|
| `X-Cakra-Policyset-Version` | versi `policy_set` yang sedang berjalan |
| `X-Cakra-Usb-State` | `blocked`, `allowed`, `none`, atau `error` |
| `X-Cakra-Usb-Detail` | keterangan singkat (maks. 200 karakter), mis. `native read_only E:` |

## Yang dilakukan agen (sejak 2.8.0, `usb_policy.py`)

Agen 2.7.0 belum menerapkannya. Sejak 2.8.0 langkah di bawah dijalankan oleh
`agent/python/usb_policy.py` (dipanggil dari `dlp_agent.py`):

- set ditolak tetap dilaporkan: `X-Cakra-Usb-Detail` diawali `set ditolak: <alasan>`
  dan `X-Cakra-Policyset-Version` tetap versi terakhir yang valid;
- blokir memasang registry `WriteProtect` (berlaku untuk USB yang dicolok sesudahnya)
  dan, bila `features.native_usb == "on"`, read-only per perangkat untuk USB yang
  sudah terpasang; USB baru diperiksa ulang setiap 10 detik oleh daemon;
- registry `WriteProtect` yang sudah aktif sebelum agen memblokir (GPO, admin lain)
  tidak dianggap milik agen dan tidak dicabut;
- blokir panel tetap berlaku di mode audit: konstanta
  `PANEL_USB_BLOCK_IN_AUDIT_MODE` di `usb_policy.py` (satu tempat untuk membaliknya),
  atau `usb_policy: {"block_in_audit_mode": false}` di `dlp_config.json` satu PC;
- di luar Windows agen melapor `error` ("bukan Windows").

Kontrak lengkapnya:

1. Pada setiap config pull, bila ada `policy_set`:
   - pin kunci: `policy_set.key_sha256` harus sama dengan pin lokal
     (`policy_key_sha256` / `-PolicyKeyPin`, atau kunci yang sudah dipakai kebijakan
     CAKRA-35). Pakai `pubkey` dari panel hanya bila sidiknya cocok dengan pin;
   - `verify_policy_set(policy_set, pubkey)`; gagal = tolak, pertahankan set terakhir
     yang valid (fail closed untuk USB yang sedang diblokir);
   - tolak `version` yang lebih kecil dari tanda tertinggi yang tersimpan (high-water
     seperti CAKRA-40, file terpisah, terikat ke panel dan kunci); versi sama = tidak
     ada perubahan;
   - tolak bila `policies[].scope.tenant` bukan tenant agen;
   - simpan set yang valid apa adanya (mis. `state/policy_set.json`) dan verifikasi
     ulang saat start.
2. Isi `config["policy_engine"]` dari set itu: `enabled: true`,
   `signed_payload: policy_set`, `pubkey: policy_set.pubkey` (setelah pin cocok),
   `min_version: policy_set.version`, lalu `_reload_policy_engine()`. Kebijakan lokal
   tanpa tanda tangan (`allow_unsigned_local`) tidak dipakai bila ada set dari panel.
3. Kontrol perangkat (berlaku untuk **semua** file, bukan hanya temuan): ambil kebijakan
   pertama menurut `priority` (angka kecil dulu) yang punya
   `device_control.removable`:
   - `block_write`: bila `features.native_usb == "on"`, `apply_device_policy(dev,
     "read_only")` untuk setiap USB storage yang terpasang dan yang baru dicolok
     (pantau kedatangan perangkat); bila tidak didukung atau gagal,
     `UsbWriteProtect.set(True)`;
   - `allow` atau tidak ada kebijakan (`policies: []`): cabut, tetapi hanya yang dipasang
     agen sendiri (`UsbWriteProtect.owned_state()`; per perangkat: kembalikan
     read_only ke false), lalu `UsbWriteProtect.set(False)`;
   - berlaku terlepas dari mode detect/prevent dan mode audit: ini perintah admin;
   - jangan mencabut saat agen crash atau panel tidak terjangkau.
4. Laporkan di header config pull berikutnya: `X-Cakra-Policyset-Version`,
   `X-Cakra-Usb-State` (`blocked`/`allowed`/`none`/`error`), `X-Cakra-Usb-Detail`.
5. Kunci config lokal baru (opsional): `policy_set_enabled` (bawaan `true`) untuk
   mematikan penerapan dari panel di PC uji.
