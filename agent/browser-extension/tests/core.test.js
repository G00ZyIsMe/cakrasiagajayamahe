"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const C = require("../src/core.js");

const cfg = C.settings({ panelUrl: "https://cakra.contoh.id/", ingestToken: "cakra_dlp_uji", deviceName: "PC-KEU-01", userName: "budi" });
const env = { browser: "Chrome 131", installId: "browser-abcd1234", now: 1765000000000 };

test("settings: checked, defaults, configured only with URL and token", () => {
  assert.equal(cfg.panelUrl, "https://cakra.contoh.id");
  assert.equal(cfg.configured, true);
  assert.equal(cfg.monitorDownloads, true);
  assert.equal(C.settings({ panelUrl: "javascript:alert(1)", ingestToken: "x" }).configured, false);
  assert.equal(C.settings({ panelUrl: "https://a.b" }).configured, false);
  const s = C.settings({ panelUrl: "https://a.b", ingestToken: "t", monitorText: false, hashMaxMB: 99999, ignoreDomains: "intra.contoh.id, Wiki.Contoh.id" });
  assert.equal(s.monitorText, false);
  assert.equal(s.hashMaxMB, 512);
  assert.deepEqual(s.ignoreDomains, ["intra.contoh.id", "wiki.contoh.id"]);
});

test("URLs lose query, fragment and credentials", () => {
  assert.equal(C.cleanUrl("https://u:p@files.example.net/a/b.zip?sig=SECRET#x"), "https://files.example.net/a/b.zip");
  assert.equal(C.cleanUrl("blob:https://mail.google.com/1234-uuid"), "https://mail.google.com/1234-uuid");
  assert.equal(C.cleanUrl("data:text/csv;base64,AAAA"), "data:");
  assert.equal(C.hostOf("https://Drive.Google.com/drive"), "drive.google.com");
});

test("ignored domains and the panel itself", () => {
  const s = C.settings({ panelUrl: "https://cakra.contoh.id", ingestToken: "t", ignoreDomains: ["contoh.id"] });
  assert.equal(C.ignored(s, "https://cakra.contoh.id/dlp.html"), true);
  assert.equal(C.ignored(s, "https://intra.contoh.id/"), true);
  assert.equal(C.ignored(s, "https://bukancontoh.id/"), false);
  assert.equal(C.ignored(cfg, "https://drive.google.com/"), false);
  const local = C.settings({ panelUrl: "http://127.0.0.1:8443", ingestToken: "t" });
  assert.equal(C.ignored(local, "http://127.0.0.1:8443/dlp"), true);
  assert.equal(C.ignored(local, "http://127.0.0.1:9000/"), false, "same host, other port");
  assert.equal(C.ignored(s, "https://CAKRA.contoh.id:443/x"), true, "default port");
});

test("upload event: shape, provider, keyword, no raw content", () => {
  const found = { hit: true, validators: ["nik"], match_count: 3, data_class: "PII", evidence: "nik x3: 3201**********01" };
  const ev = C.uploadEvent(cfg, env, { name: "nasabah.csv", size: 2048, sha256: "ab".repeat(32), found },
    "https://drive.google.com/drive/my-drive?usp=x", "input");
  assert.deepEqual(
    { policy: ev.policy, severity: ev.severity, activity: ev.activity, url: ev.url, path: ev.path,
      host: ev.host, user: ev.user, origin_app: ev.origin_app, dest_provider: ev.dest_provider, data_class: ev.data_class },
    { policy: "BROWSER-UPLOAD-SENSITIVE", severity: "high", activity: "upload", url: "https://drive.google.com/drive/my-drive",
      path: "nasabah.csv", host: "PC-KEU-01", user: "budi", origin_app: "Chrome 131", dest_provider: "Google Drive", data_class: "PII" });
  assert.equal(ev.action, "report");
  assert.equal(ev.sha256, "ab".repeat(32));
  assert.equal(ev.ts, 1765000000);
  const plain = C.uploadEvent(cfg, env, { name: "payroll Des.xlsx", size: 1, sha256: "bad" }, "https://mail.google.com/mail/u/0/", "drop");
  assert.equal(plain.severity, "medium");
  assert.equal(plain.sha256, undefined);
  assert.equal(plain.dest_provider, "Gmail");
  assert.equal(C.uploadEvent(cfg, env, { name: "foto.jpg", size: 1 }, "https://example.org/", "input").severity, "low");
});

test("download event from a DownloadItem", () => {
  const ev = C.downloadEvent(cfg, env, {
    id: 7, url: "https://files.example.net/a.zip?token=SECRET", finalUrl: "https://cdn.example.net/a.zip?sig=S",
    referrer: "https://portal.example.net/list?id=1", filename: "C:\\Users\\budi\\Downloads\\nasabah_2026.csv",
    fileSize: 4096, mime: "text/csv", startTime: "2026-12-12T03:00:00.000Z" });
  assert.equal(ev.activity, "download");
  assert.equal(ev.url, "https://cdn.example.net/a.zip");
  assert.equal(ev.origin_url, "https://cdn.example.net/a.zip");
  assert.equal(ev.referrer_url, "https://portal.example.net/list");
  assert.equal(ev.path, "C:\\Users\\budi\\Downloads\\nasabah_2026.csv");
  assert.equal(ev.severity, "medium");
  assert.equal(ev.ts, Math.round(Date.parse("2026-12-12T03:00:00.000Z") / 1000));
  assert.ok(!JSON.stringify(ev).includes("SECRET"));
});

test("text event carries only masked evidence", () => {
  const ev = C.textEvent(cfg, env, { hit: true, validators: ["password"], match_count: 1, data_class: "CREDENTIAL", evidence: "password x1: password=********" },
    "https://web.whatsapp.com/", "paste");
  assert.equal(ev.policy, "BROWSER-TEXT-SENSITIVE");
  assert.equal(ev.origin_type, "clipboard");
  assert.equal(ev.activity, "send");
  assert.equal(ev.dest_provider, "WhatsApp Web");
});

test("no device name: the install id stands in", () => {
  const s = C.settings({ panelUrl: "https://a.b", ingestToken: "t" });
  const ev = C.uploadEvent(s, env, { name: "a.txt", size: 1 }, "https://x.y/", "input");
  assert.equal(ev.host, "browser-abcd1234");
  assert.equal(ev.user, undefined);
});

test("queue: dedup, cap, batch", () => {
  const st = C.emptyState();
  const ev = C.uploadEvent(cfg, env, { name: "a.txt", size: 1 }, "https://x.y/", "input");
  assert.equal(C.enqueue(st, ev, 0), true);
  assert.equal(C.enqueue(st, { ...ev }, 1), false);
  assert.equal(st.deduped, 1);
  // spread over several rate windows: the cap, not the rate limit, is tested
  for (let i = 0; i < C.QUEUE_MAX + 5; i++) C.enqueue(st, { ...ev, path: "f" + i }, 2 + Math.floor(i / C.RATE_MAX) * C.RATE_WINDOW);
  assert.equal(st.queue.length, C.QUEUE_MAX);
  assert.equal(st.dropped, 6);
  assert.equal(C.batch(st, 3).length, C.BATCH_MAX);
});

test("queue: success, then a resend within the window is a duplicate", () => {
  const st = C.emptyState();
  const ev = C.uploadEvent(cfg, env, { name: "a.txt", size: 1 }, "https://x.y/", "input");
  C.enqueue(st, ev, 0);
  const b = C.batch(st, 0);
  C.settle(st, b, 200, 10, 0, "");
  assert.equal(st.queue.length, 0);
  assert.equal(st.lastOk, 10);
  assert.equal(C.enqueue(st, ev, 20), false);
  C.prune(st, 10 + C.SENT_TTL);
  assert.equal(C.enqueue(st, ev, 10 + C.SENT_TTL), true);
});

test("queue: backoff on network error and 5xx, Retry-After on 429", () => {
  const st = C.emptyState();
  C.enqueue(st, C.uploadEvent(cfg, env, { name: "a.txt", size: 1 }, "https://x.y/", "input"), 0);
  let b = C.batch(st, 0);
  C.settle(st, b, 0, 1000, 0, "Panel tidak terjangkau");
  assert.equal(st.queue.length, 1);
  assert.ok(st.nextTry >= 1000 + 24000 && st.nextTry <= 1000 + 36000, st.nextTry);
  assert.deepEqual(C.batch(st, 2000), [], "waits");
  C.settle(st, b, 503, 2000, 0, "");
  assert.ok(st.nextTry - 2000 >= 48000, "doubles");
  C.settle(st, b, 429, 3000, 600, "");
  assert.ok(st.nextTry - 3000 >= 600000);
  for (let i = 0; i < 20; i++) C.settle(st, b, 0, 0, 0, "");
  assert.ok(st.nextTry <= 36 * 60 * 1000, "capped");
  C.settle(st, b, 401, 0, 0, "");
  assert.equal(st.nextTry, C.AUTH_WAIT);
  assert.equal(st.queue.length, 1, "kept on auth error");
});

test("queue: a refused batch is dropped, not retried forever", () => {
  const st = C.emptyState();
  C.enqueue(st, C.uploadEvent(cfg, env, { name: "a.txt", size: 1 }, "https://x.y/", "input"), 0);
  C.settle(st, C.batch(st, 0), 400, 5, 0, "");
  assert.equal(st.queue.length, 0);
  assert.equal(st.dropped, 1);
  assert.equal(st.nextTry, 0);
});

test("sha256 fallback equals node crypto", () => {
  for (const n of [0, 1, 55, 56, 63, 64, 65, 1000, 70000]) {
    const buf = crypto.randomBytes(n);
    assert.equal(C.sha256Hex(new Uint8Array(buf)), crypto.createHash("sha256").update(buf).digest("hex"), "len " + n);
  }
});

test("settings: plain http only to this PC itself", () => {
  assert.equal(C.settings({ panelUrl: "http://cakra.contoh.id", ingestToken: "t" }).configured, false);
  assert.equal(C.settings({ panelUrl: "http://10.0.0.5:8000", ingestToken: "t" }).configured, false);
  assert.equal(C.settings({ panelUrl: "http://localhost:8000", ingestToken: "t" }).configured, true);
  assert.equal(C.settings({ panelUrl: "http://127.0.0.1:8000", ingestToken: "t" }).configured, true);
  assert.equal(C.settings({ panelUrl: "https://cakra.contoh.id", ingestToken: "t" }).configured, true);
});

test("queue: rate limit on new events per window", () => {
  const st = C.emptyState();
  const ev = C.uploadEvent(cfg, env, { name: "a.txt", size: 1 }, "https://x.y/", "input");
  let ok = 0;
  for (let i = 0; i < C.RATE_MAX + 50; i++) if (C.enqueue(st, { ...ev, path: "g" + i }, 5)) ok++;
  assert.equal(ok, C.RATE_MAX);
  assert.equal(C.enqueue(st, { ...ev, path: "after" }, 5 + C.RATE_WINDOW), true);
});
