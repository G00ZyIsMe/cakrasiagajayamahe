# Onboarding Multi-Server Klien — CAKRA SIAGA

**Satu perintah per server klien → langsung jadi node Cakra terkelola.**

---

## 1. Konsep

Pola yang sama dengan `payload/bore.sh`: satu script bootstrap idempoten yang
dijalankan **di server klien**, lalu server itu otomatis:

1. Memasang **public key panel** ke `authorized_keys` → panel SSH keyless (tanpa password).
2. (Opsional) memasang **bore tunnel balik** bila klien di belakang NAT/CGNAT.
3. **Mendaftarkan diri ke Fleet panel** via API → auto-recon langsung jalan.
4. Memasang **self-heal timer** systemd harian (re-verify key + enroll ulang bila putus).

Scope-lock ROE tetap di panel: host klien **harus** ada di `tools/scope.manifest.json`,
kalau tidak enroll ditolak panel dengan pesan jelas.

---

## 2. Prasyarat

| Sisi | Syarat |
|---|---|
| Panel | `POST /api/login` berfungsi; endpoint `GET /api/fleet/pubkey` aktif |
| Panel | `tools/scope.manifest.json` memuat host/IP klien (atau subnetnya) |
| Klien | Linux (apt/dnf/yum), root, `curl` + `python3`, sshd jalan |
| Klien | Outbound ke panel (HTTP port panel) terbuka |

---

## 3. Ambil token admin panel

```bash
TOKEN=$(curl -sS --noproxy '*' -X POST http://157.20.159.35:18082/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password_panel>"}' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
echo "$TOKEN"
```

---

## 4. Onboarding satu server klien

Salin `tools/cakra-node.sh` ke server klien, lalu jalankan sebagai root:

```bash
CAKRA_PANEL=http://157.20.159.35:18082 \
CAKRA_TOKEN="$TOKEN" \
NODE_NAME="web-prod-01" \
bash cakra-node.sh
```

Hasil yang diharapkan: key panel terpasang, node muncul di **Manajemen Fleet**,
dan auto-recon panel berjalan.

### Opsi environment

| Var | Default | Fungsi |
|---|---|---|
| `NODE_NAME` | hostname | Nama node di Fleet |
| `NODE_USER` | `root` | User SSH yang dipakai panel |
| `NODE_SSH_PORT` | autodetect sshd | Port SSH lokal |
| `NODE_HOST` | autodetect IP publik | Host/IP yang dipakai panel untuk SSH |
| `BORE_ENABLE` | `0` | `1` = pasang tunnel bore.pub (klien NAT) |
| `BORE_PORT` | bebas/reuse | Port tunnel |
| `HEAL_ENABLE` | `1` | `1` = self-heal timer harian |

### Klien di belakang NAT / CGNAT

```bash
CAKRA_PANEL=http://157.20.159.35:18082 \
CAKRA_TOKEN="$TOKEN" \
NODE_NAME="klien-nat-01" \
BORE_ENABLE=1 \
bash cakra-node.sh
```

Panel lalu menjangkau klien via `bore.pub:<port>` — pola yang sama dengan
`payload/bore.sh` (auto-fix DNS bore.pub, port reuse, systemd `Restart=always`).

---

## 5. Onboarding massal (banyak server)

Dari mesin operator yang punya SSH ke semua klien:

```bash
PANEL=http://157.20.159.35:18082
TOKEN=xxxx
for h in 10.0.0.11 10.0.0.12 10.0.0.13; do
  scp tools/cakra-node.sh root@$h:/root/
  ssh root@$h "CAKRA_PANEL=$PANEL CAKRA_TOKEN=$TOKEN NODE_NAME=node-$h bash /root/cakra-node.sh"
done
```

Atau dengan Ansible `script` module — `cakra-node.sh` idempoten, aman diulang.

---

## 6. Operasional

```bash
bash cakra-node.sh status      # status node + tunnel
bash cakra-node.sh uninstall   # cabut key, timer, tunnel
```

Di panel: node muncul di **Manajemen Fleet**; patrol, recon, patch, terminal
semua aktif seperti node yang ditambah manual lewat UI.

---

## 7. Keamanan

- **Scope-lock ROE** tetap di panel — enroll ditolak bila host di luar manifest.
- Public key panel ditandai komentar `garuda-panel` di `authorized_keys` →
  `uninstall` mencabut hanya baris itu, tidak menyentuh key lain.
- Token admin disimpan hanya di systemd unit heal (mode 600, root-only) dan
  state dir `/root/.cakra-node` (700).
- Bore tunnel opsional; tanpa tunnel, panel butuh jalur SSH langsung ke klien.

---

## 8. File terkait

| File | Fungsi |
|---|---|
| `tools/cakra-node.sh` | Bootstrap node klien (script utama) |
| `server/app.py` → `GET /api/fleet/pubkey` | Panel expose public key untuk node |
| `docs/DEPLOY-LINUX.md` | Deploy panel itu sendiri |
