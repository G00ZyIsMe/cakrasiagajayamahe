#!/bin/bash
set -e

SERVER_NAME="${SERVER_NAME:-fleet-node}"
mkdir -p /root/.ssh
chmod 700 /root/.ssh

[ -f /keys/id_ed25519.pub ] && chmod 644 /keys/id_ed25519.pub 2>/dev/null || true

# kunci publik panel: wajib ada sebelum sshd melayani (race dengan boot panel)
until [ -f /keys/id_ed25519.pub ]; do
  echo "[entrypoint] menunggu kunci publik panel…"
  sleep 2
done

sync_key() {
    cmp -s /keys/id_ed25519.pub /root/.ssh/authorized_keys && return 0
    cp /keys/id_ed25519.pub /root/.ssh/authorized_keys
    chmod 600 /root/.ssh/authorized_keys
    echo "[entrypoint] authorized_keys disinkron dari kunci panel."
}
sync_key
( while true; do sleep 10; sync_key; done ) &

cat > /var/www/html/index.html <<HTML
<!doctype html><html lang="id"><head><meta charset="utf-8">
<title>${SERVER_NAME}</title>
<style>body{font-family:sans-serif;background:#101820;color:#e6edf3;margin:8vw}
code{background:#1c2733;padding:2px 6px;border-radius:4px}</style></head><body>
<h1>${SERVER_NAME}</h1>
<p>Portal korporat internal. Perhatikan: direktori <code>uploads/</code> tidak
memvalidasi tipe file — ketauan (potensi) masuk dari sinilah penyerang menaruh artefak.</p>
</body></html>
HTML
echo "${SERVER_NAME} node aktif." > /var/www/html/about.txt

exec /usr/sbin/sshd -D -e
