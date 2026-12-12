// Prints events exactly as the extension builds them, for the server test
// (server/core/tests/test_dlp_browser.py). Made-up data only.
"use strict";
const C = require("../src/core.js");
const D = require("../src/detect.js");

const cfg = C.settings({ panelUrl: "https://cakra.contoh.id", ingestToken: "x", deviceName: "PC-KEU-01", userName: "budi" });
const env = { browser: "Edge 131", installId: "browser-00000000", now: Number(process.argv[2] || Date.now()) };
const nik = D.inspect("nama,nik\nBudi,3201011205900001\nAni,3201015205900002\n");
const pwd = D.inspect("akun vpn: budi password: Kantor#2026Baru");

process.stdout.write(JSON.stringify({
  upload_sensitive: C.uploadEvent(cfg, env, { name: "nasabah.csv", size: 2048, sha256: "ab".repeat(32), found: nik },
    "https://drive.google.com/drive/my-drive?usp=sharing", "input"),
  upload_second: C.uploadEvent(cfg, env, { name: "foto.jpg", size: 9000, sha256: "cd".repeat(32) },
    "https://drive.google.com/drive/my-drive", "drop"),
  upload_payroll_mail: C.uploadEvent(cfg, env, { name: "payroll.xlsx", size: 5000, sha256: "ef".repeat(32) },
    "https://mail.google.com/mail/u/0/", "input"),
  download: C.downloadEvent(cfg, env, { url: "https://files.example.net/a.csv?token=RAHASIA", finalUrl: "https://files.example.net/a.csv?token=RAHASIA",
    referrer: "https://portal.example.net/list", filename: "C:\\Users\\budi\\Downloads\\a.csv", fileSize: 4096, mime: "text/csv" }),
  text_paste: C.textEvent(cfg, env, pwd, "https://web.whatsapp.com/", "paste"),
}));
