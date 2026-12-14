"""End-to-end: the unpacked extension in headless Chromium reports to a local Cakra.

    <python with playwright> agent/browser-extension/tests/e2e_playwright.py \
        --server-python <python with the Cakra requirements> [--shots DIR]

Starts a Cakra server on 127.0.0.1 with a temporary data dir and a web ingest token,
a static test site on another loopback port, and Chromium with the extension. The
page attaches files (picker, drag and drop, paste), downloads a file and sends a
pasted password. Then it checks /api/dlp/flow, the data the DLP page tab "Alur Data"
shows. Everything it starts is stopped at the end. Made-up data only.
"""
from __future__ import annotations

import argparse
import functools
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(EXT))
NIK1, NIK2 = "3201011205900001", "3201015205900002"

SERVER = r'''
import json, os, sys
repo, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
sys.path.insert(0, repo); os.chdir(repo)
import uvicorn
from server import app as w
from server.core import auth, dlp

@w.app.on_event("startup")
def seed():
    auth.create_user("e2e-auditor", "Rahasia#2026x", "auditor", actor="admin")
    s = auth.create_session(auth.get_user_by_username("e2e-auditor"))
    tok = dlp.create_ingest_token("web", "browser-e2e", shared=True)["token"]
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"web": tok, "auditor": s["token"]}, fh)

uvicorn.run(w.app, host="127.0.0.1", port=port, log_level="warning")
'''

PAGE = """<!doctype html><meta charset=utf-8><title>Uji ekstensi Cakra</title>
<h1>Halaman uji</h1>
<form id=f onsubmit="event.preventDefault()">
  <input type=file id=file multiple>
  <textarea id=msg></textarea>
  <button id=send type=submit>Kirim</button>
</form>
<div id=drop style="width:200px;height:60px;border:1px dashed #999">taruh file</div>
<a id=dl href="files/nasabah_export.csv?token=RAHASIA-UNDUH" download>unduh</a>
<script>
for (const t of ['dragover','drop']) document.getElementById('drop').addEventListener(t, e => e.preventDefault());
</script>
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_site(root: str) -> None:
    os.makedirs(os.path.join(root, "files"))
    with open(os.path.join(root, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(PAGE)
    with open(os.path.join(root, "files", "nasabah_export.csv"), "w", encoding="utf-8") as fh:
        fh.write("nama,nik\nBudi,%s\n" % NIK1)
    with zipfile.ZipFile(os.path.join(root, "payroll.xlsx"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("xl/sharedStrings.xml", "<sst><si><t>Nama</t></si><si><t>NIK</t></si>"
                   "<si><t>Budi</t></si><si><t>%s</t></si><si><t>Ani</t></si><si><t>%s</t></si></sst>"
                   % (NIK1, NIK2))
        z.writestr("xl/worksheets/sheet1.xml", "<worksheet><sheetData/></worksheet>")
    with open(os.path.join(root, "laporan.txt"), "w", encoding="utf-8") as fh:
        fh.write("Notulen rapat mingguan, tanpa data pribadi.\n")


def wait_http(url: str, timeout: float = 60) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=2)
            return
        except Exception:  # noqa: BLE001
            time.sleep(0.5)
    raise RuntimeError("not up: " + url)


def get_json(url: str, token: str) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def run(args) -> int:
    from playwright.sync_api import sync_playwright

    tmp = tempfile.mkdtemp(prefix="cakra-ext-e2e-")
    site = os.path.join(tmp, "site")
    make_site(site)
    tokens_path = os.path.join(tmp, "tokens.json")
    cport, sport = free_port(), free_port()
    panel = "http://127.0.0.1:%d" % cport
    env = dict(os.environ, DATA_DIR=os.path.join(tmp, "data"), REPORTS_DIR=os.path.join(tmp, "reports"),
               GARUDA_ADMIN_PASSWORD="TestAdmin#2026", GARUDA_RELAXED_LOGIN="1")
    os.makedirs(env["DATA_DIR"]); os.makedirs(env["REPORTS_DIR"])
    log = open(os.path.join(tmp, "server.log"), "w")
    srv = subprocess.Popen([args.server_python, "-c", SERVER, REPO, str(cport), tokens_path],
                           env=env, stdout=log, stderr=subprocess.STDOUT)
    httpd = http.server.ThreadingHTTPServer(
        ("127.0.0.1", sport), functools.partial(_Quiet, directory=site))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    failures = []

    def check(cond, what):
        print(("PASS " if cond else "FAIL ") + what)
        if not cond:
            failures.append(what)

    try:
        wait_http(panel + "/api/health")
        for _ in range(60):
            if os.path.exists(tokens_path):
                break
            time.sleep(0.5)
        with open(tokens_path, encoding="utf-8") as fh:
            tok = json.load(fh)
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                os.path.join(tmp, "profile"), headless=True, accept_downloads=True, channel="chromium",
                args=["--disable-extensions-except=" + EXT, "--load-extension=" + EXT])
            try:
                sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker", timeout=20000)
                # unpacked install: settings through local storage instead of Group Policy
                sw.evaluate("""cfg => chrome.storage.local.set({devConfig: cfg})""", {
                    "panelUrl": panel, "ingestToken": tok["web"], "deviceName": "PC-UJI-01", "userName": "budi.uji"})
                page = ctx.new_page()
                page.goto("http://127.0.0.1:%d/index.html" % sport)
                page.wait_for_timeout(500)
                # 1. file picker: xlsx with two NIK and a plain text file
                page.set_input_files("#file", [os.path.join(site, "payroll.xlsx"), os.path.join(site, "laporan.txt")])
                # 2. drag and drop of a file made in the page
                page.evaluate("""() => {
                  const dt = new DataTransfer();
                  dt.items.add(new File(['nik,nama\\n%s,Budi\\n'], 'dump_nasabah.csv', {type: 'text/csv'}));
                  document.getElementById('drop').dispatchEvent(new DragEvent('drop', {dataTransfer: dt, bubbles: true, cancelable: true}));
                }""" % NIK1)
                # 3. pasted password, then sent with Enter
                page.evaluate("""() => {
                  const t = document.getElementById('msg'); t.focus();
                  const dt = new DataTransfer(); dt.setData('text/plain', 'akun vpn budi password: Kantor#2026Baru');
                  t.dispatchEvent(new ClipboardEvent('paste', {clipboardData: dt, bubbles: true, cancelable: true}));
                }""")
                page.fill("#msg", "NIK nasabah %s mohon dicek" % NIK2)
                page.press("#msg", "Enter")
                # 4. download
                with page.expect_download() as dl:
                    page.click("#dl")
                dl.value.path()
                # popup notice
                ext_id = sw.url.split("/")[2]
                pop = ctx.new_page()
                pop.goto("chrome-extension://%s/popup/popup.html" % ext_id)
                for _ in range(30):  # extension pages forbid eval, so no wait_for_function
                    if pop.inner_text("#state") != "Memuat…":
                        break
                    pop.wait_for_timeout(500)
                notice = pop.inner_text("body")
                check("dipantau oleh organisasi" in notice, "popup shows the monitoring notice")
                check(pop.inner_text("#state") == "Terhubung", "popup: connected to the panel")
                if args.shots:
                    os.makedirs(args.shots, exist_ok=True)
                    pop.screenshot(path=os.path.join(args.shots, "popup.png"))

                flow = {}
                for _ in range(40):  # the worker sends after ~3 s
                    page.wait_for_timeout(1000)
                    flow = get_json(panel + "/api/dlp/flow", tok["auditor"])
                    if len(flow.get("events", [])) >= 6:
                        break
                evs = flow.get("events", [])
                st = sw.evaluate("""async () => { const s = await chrome.storage.local.get(['q', 'check']);
                  const q = s.q || {queue: []};
                  return {queued: q.queue.length, lastError: q.lastError, lastStatus: q.lastStatus,
                          deduped: q.deduped, accepted: q.accepted, check: s.check}; }""")
                print("extension state:", json.dumps(st))
                by_name = {e.get("file_name") or e["details"].get("policy"): e for e in evs}
                print("events:", json.dumps([{k: e.get(k) for k in ("file_name", "direction", "origin", "dest",
                                                                       "risk_score")} for e in evs]))
                x = by_name.get("payroll.xlsx") or {}
                check(x.get("direction") == "out" and (x.get("details") or {}).get("validators") == ["nik"]
                      and (x.get("details") or {}).get("match_count") == 2,
                      "xlsx upload: outgoing, 2 NIK found inside the workbook")
                check(len(x.get("sha256") or "") == 64, "xlsx upload carries sha256")
                check((x.get("details") or {}).get("origin_app", "").startswith(("Chrome", "Chromium", "Edge")),
                      "origin_app is the browser")
                t = by_name.get("laporan.txt") or {}
                check(t.get("direction") == "out" and "validators" not in (t.get("details") or {}),
                      "plain text upload reported without findings")
                d = by_name.get("dump_nasabah.csv") or {}
                check((d.get("details") or {}).get("validators") == ["nik"], "drag and drop upload with NIK")
                # Playwright saves downloads under a random name; a normal browser keeps the real one
                n = next((e for e in evs if e.get("direction") == "in"), {})
                check(n.get("direction") == "in" and n.get("origin") == "127.0.0.1"
                      and n.get("dest") == "PC-UJI-01", "download: incoming, from the site, to the PC")
                check("RAHASIA-UNDUH" not in json.dumps(evs), "query tokens are not sent")
                texts = [e for e in evs if (e.get("details") or {}).get("policy") == "BROWSER-TEXT-SENSITIVE"]
                kinds = sorted(v for e in texts for v in e["details"].get("validators", []))
                check(kinds == ["nik", "password"], "pasted password and typed NIK reported (%s)" % kinds)
                raw = json.dumps(evs)
                check(NIK1 not in raw and NIK2 not in raw and "Kantor#2026Baru" not in raw,
                      "no raw NIK or password reached the server")
                check(bool(evs) and all(e.get("user") == "budi.uji" and e.get("host") == "PC-UJI-01" for e in evs),
                      "user and PC from the settings")

                if args.shots:
                    dash = ctx.new_page()
                    dash.goto(panel + "/login.html")
                    dash.evaluate("t => { try { localStorage.setItem('garuda_token', t); sessionStorage.setItem('garuda_token', t); } catch (e) {} }",
                                  tok["auditor"])
                    dash.goto(panel + "/dlp")
                    dash.wait_for_timeout(1500)
                    dash.click("button.tab[data-tab=events]")
                    dash.wait_for_timeout(1500)
                    shown = dash.inner_text("#fl-body")
                    check("payroll.xlsx" in shown and "BROWSER-DOWNLOAD" in shown,
                          "DLP page, tab Alur Data, lists the browser events")
                    dash.screenshot(path=os.path.join(args.shots, "dlp.png"), full_page=True)
            finally:
                ctx.close()
    finally:
        httpd.shutdown()
        srv.terminate()
        try:
            srv.wait(timeout=15)
        except subprocess.TimeoutExpired:
            srv.kill()
        log.close()
    print("\n%d failed" % len(failures))
    return 1 if failures else 0


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D401
        pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--server-python", default=sys.executable)
    ap.add_argument("--shots", help="save screenshots of the popup and the DLP page here")
    sys.exit(run(ap.parse_args()))
