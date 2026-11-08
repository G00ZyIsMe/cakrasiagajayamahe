"""Portal Data Satuan — target dummy Lab Merah.

Web app kecil tiruan: 2 halaman (login + dashboard) — sengaja ditanam
vuln yang kamera-ready:
  V-01  SQL injection  → login bypass (' OR '1'='1)
  V-02  Brute-force    → tidak ada rate limit pada POST /login
  V-03  Broken Access  → /admin tanpa pemeriksaan sesi

Untuk kerentanan kamera-less (Stored XSS, Upload RCE) → dibahas di
DOKUMEN/video saja merujuk hasil Vanguard pre-mortem, bukan dibuat hidup.
CATATAN etika: vuln ini hidup di container terisolasi jaringan Lab Merah
saja. Menjalankan ini keluar dari lab = melanggar SCOPE MANIFEST.
"""
import json
import os
import sqlite3
from datetime import datetime, timezone

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from flask import Flask, redirect, render_template_string, request, url_for

app = Flask(__name__)
DB_PATH = os.environ.get("LAB_DB", "/data/portal.db")
LOG_PATH = os.environ.get("LAB_LOG", "/logs/lab.jsonl")


# ── tiny JSONL access log (dibaca SOC agent) ──────────────────
def log(event: str, **kw):
    rec = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **kw}
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError:  # volume belum termount — jangan bikin app mati
        pass


@app.after_request
def access_log(resp):
    log("http_access", src_ip=request.remote_addr,
        method=request.method, path=request.path, status=resp.status_code)
    return resp


@app.before_request
def init_db():
    if getattr(app, "_db_ready", False):
        return
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.execute("CREATE TABLE IF NOT EXISTS prajurit(id INTEGER PRIMARY KEY, nama TEXT, pangkat TEXT, unit TEXT)")
    con.execute("INSERT OR IGNORE INTO prajurit VALUES (1,'Adnan','Sertu','Batalyon A'),(2,'Budi','Sersan','Batalyon B')")
    con.execute("CREATE TABLE IF NOT EXISTS pengguna(id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    con.execute("INSERT OR IGNORE INTO pengguna VALUES (1,'admin','kartika2026')")
    con.commit(); con.close()
    app._db_ready = True


# ── halaman ──────────────────────────────────────────────────
LOGIN_HTML = """
<h2>🪖 Portal Data Satuan</h2>
<form method="post" action="/login">
  <input name="username" placeholder="username"><br>
  <input name="password" placeholder="password" type="password"><br>
  <button>Login</button>
</form>
<pre>{{msg}}</pre>
"""

DASH_HTML = "<h2>📋 Dashboard Satuan</h2><p>Selamat datang, {{user}}.</p><a href='/admin'>Panel Admin</a>"
ADMIN_HTML = "<h2>🔓 Panel Admin (NO AUTH CHECK)</h2><pre>{{rows}}</pre>"


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # ⚠ V-01: SQLi — query dibangun pakai f-string, bukan parameter
        con = sqlite3.connect(DB_PATH)
        cur = con.execute(f"SELECT username FROM pengguna WHERE username='{u}' AND password='{p}'")
        row = cur.fetchone()
        con.close()
        log("login_attempt", src_ip=request.remote_addr, user=u,
            success=bool(row))          # log TANPA rate limit → V-02 brute-forceable
        if row:
            return redirect(url_for("dashboard", user=row[0]))
        msg = "Login gagal. Coba lagi."
    return render_template_string(LOGIN_HTML, msg=msg)


@app.route("/dashboard")
def dashboard():
    return render_template_string(DASH_HTML, user=request.args.get("user", "?"))


@app.route("/admin")
def admin():
    # ⚠ V-03: tidak ada check sesi/role — siapa pun boleh lihat sensus!
    con = sqlite3.connect(DB_PATH)
    rows = str(con.execute("SELECT * FROM prajurit").fetchall()); con.close()
    log("admin_access", src_ip=request.remote_addr)
    return render_template_string(ADMIN_HTML, rows=rows)


@app.route("/api/health")
def health():
    return {"status": "ok", "service": "portal-data-satuan"}


if __name__ == "__main__":
    port = int(os.environ.get("PORT_LAB", os.environ.get("PORT", "18001")))
    app.run(host="0.0.0.0", port=port)
