# DLP Playbook Builder

Playbook adalah aturan deteksi yang dibuat operator, diuji, ditandatangani, dan
dikirim ke endpoint Windows. Endpoint hanya menjalankan payload yang tanda tangan
verifikasinya lolos; playbook tidak dieksekusi sebagai kode.

## Model keamanan

- Setiap versi playbook di-hash dan ditandatangani RSA-2048/SHA-256 (RS256).
- Endpoint menyimpan public key dari `/api/dlp/playbooks/agent-key`.
- Payload berisi metadata kanonis, fingerprint, versi, rules, dan signature.
- Endpoint menolak payload tanpa signature valid atau dengan fingerprint yang
  tidak cocok.
- Setiap perubahan (create, rule, activate, rollback, archive) masuk audit
  hash-chain `secure_audit`.
- Hanya role `superadmin`, `admin`, `operator`, dan `supervisor` yang boleh
  menulis. Semua user terautentikasi boleh membaca.

## Alur UI

1. Buka **DLP → Playbook Builder**.
2. **Baru** membuat draft playbook.
3. Tambah rule: path glob, regex nama file, regex konten, ekstensi, ukuran,
   data class, severity, dan aksi.
4. **Test** menjalankan draft terhadap teks, path, nama file, hash, atau file
   yang di-upload. Hasilnya menjelaskan rule mana yang cocok.
5. **Aktifkan** mempromosikan versi ke status aktif. Hanya satu versi aktif per
   playbook.
6. **Riwayat** menampilkan versi, diff, dan tombol rollback.
7. **Arsip** menyembunyikan playbook dari daftar aktif tanpa menghapus audit.

## API

Semua endpoint di bawah memerlukan Bearer token panel.

| Method | Path | Fungsi |
|---|---|---|
| GET | `/api/dlp/playbooks` | daftar playbook |
| POST | `/api/dlp/playbooks` | buat draft |
| GET | `/api/dlp/playbooks/{id}` | detail versi |
| PUT | `/api/dlp/playbooks/{id}` | update metadata |
| POST | `/api/dlp/playbooks/{id}/rules` | tambah rule |
| POST | `/api/dlp/playbooks/{id}/test` | uji rule |
| POST | `/api/dlp/playbooks/{id}/activate` | aktifkan versi |
| POST | `/api/dlp/playbooks/{id}/rollback` | rollback |
| POST | `/api/dlp/playbooks/{id}/archive` | arsip |
| GET | `/api/dlp/playbooks/{id}/history` | riwayat versi |
| GET | `/api/dlp/playbooks/{id}/diff?a=&b=` | diff versi |
| POST | `/api/dlp/playbooks/test-all` | uji semua rule aktif |
| POST | `/api/dlp/playbooks/fingerprint?name=<file>` | fingerprint: raw file body (not multipart), hashed while streaming, never stored |
| GET | `/api/dlp/playbooks/agent-key` | public key endpoint |
| GET | `/api/dlp/playbooks/audit` | audit chain playbook |

## Aturan rule

```json
{
  "name": "NIK pada CSV",
  "path_glob": "*.csv",
  "name_regex": "(?i)(nasabah|customer|pii)",
  "content_regex": "\\b\\d{16}\\b",
  "extensions": ["csv", "txt"],
  "min_bytes": 1,
  "max_bytes": 10485760,
  "data_class": "PII",
  "severity": "high",
  "action": "block",
  "enabled": true
}
```

Regex divalidasi saat create/update. Rule tanpa path/name/content regex yang
valid akan ditolak. `max_bytes` dibatasi; file lebih besar tidak dibaca penuh.

## Endpoint

Saat poll config, agen menerima:

```json
{
  "feature_playbooks": true,
  "playbook_version": 7,
  "playbook_public_key": "-----BEGIN PUBLIC KEY-----...",
  "playbooks": [
    {"id": 1, "version": 3, "name": "NIK pada CSV", "rules": []}
  ],
  "playbook_signature": "base64..."
}
```

Agen menyimpan cache bertanda tangan. Jika signature gagal, cache lama tetap
dipakai; playbook baru tidak diterapkan. Event yang cocok membawa
`playbook_id`, `playbook_name`, `playbook_version`, dan `playbook_rule`.

## Operasional

- Rotasi keypair: ganti file key, restart panel, lalu endpoint akan mengambil
  public key baru pada poll berikutnya. Payload lama tidak lagi valid.
- `ENABLE_PLAYBOOKS=false` mematikan endpoint playbook dan UI akan menampilkan
  error feature flag.
- Audit dapat diverifikasi dari UI atau `GET /api/dlp/playbooks/audit`.
- Jangan menaruh regex yang catastrophic backtracking; gunakan pola sederhana
  dan uji dengan file besar sebelum aktivasi.
