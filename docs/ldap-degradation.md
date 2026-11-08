# Uji degradasi AD/LDAP

Skenario: seluruh layanan AD/LDAP dimatikan (`ldap://127.0.0.1:1`, connection
refused). Platform harus tetap hidup, dan aksi identity harus gagal dengan pesan
yang jelas — bukan 500 tanpa konteks.

Perintah:

```bash
env GARUDA_LDAP_URL=ldap://127.0.0.1:1 \
    GARUDA_LDAP_BASE_DN='dc=lab,dc=local' \
    GARUDA_LDAP_BIND_DN='cn=svc,dc=lab,dc=local' \
    GARUDA_LDAP_BIND_PASSWORD=x \
    python3 -m uvicorn server.app:app --host 127.0.0.1 --port 18080
```

Hasil (2026-11-08):

| uji | hasil |
|---|---|
| `GET /api/health` | **200** — platform tetap naik |
| `POST /api/identity/lookup` | **400** `{"detail":"LDAP tidak tersedia: socket connection error while opening: [Errno 111] Connection refused"}` |
| `POST /api/identity/disable` | **400** `{"detail":"LDAP tidak tersedia: socket connection error while opening: [Errno 111] Connection refused"}` |
| `GET /api/identity/state` | 200, `mode=ldap`, `configured=true` |

Perbaikan: `identity._bind_safe()` membungkus kegagalan socket/bind menjadi
`ValueError`, sehingga route mengembalikan 400 dengan sebab yang bisa
ditindaklanjuti. Tanpa perbaikan ini kedua endpoint mengembalikan 500
`Internal Server Error`.

Bukti mentah: `/tmp/opencode/ldapdeg/lookup.json`, `/tmp/opencode/ldapdeg/disable.json`,
log `/tmp/opencode/ldapdeg/server.log`.
