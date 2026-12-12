/*
 * Service worker: settings from enterprise policy, downloads, the offline queue and
 * the POST to Cakra (/api/dlp/ingest, channel web, header X-DLP-Token).
 */
/* global importScripts, CakraCore */
importScripts("core.js");

var C = CakraCore;
var FLUSH_ALARM = "cakra-flush";
var CHECK_ALARM = "cakra-check";
var lock = Promise.resolve();      // one read-modify-write of the queue at a time

// ── settings ──────────────────────────────────────────────────────────────
function managed() {
  return new Promise(function (resolve) {
    try {
      chrome.storage.managed.get(null, function (v) {
        resolve(chrome.runtime.lastError ? {} : (v || {}));
      });
    } catch (e) { resolve({}); }
  });
}

var installType = null;
function devInstall() {
  if (installType !== null) return Promise.resolve(installType === "development");
  return new Promise(function (resolve) {
    chrome.management.getSelf(function (info) {
      installType = (info && info.installType) || "";
      resolve(installType === "development");
    });
  });
}

/**
 * Policy wins. Only an unpacked (development) copy also reads `devConfig` from local
 * storage, for testing without Group Policy; a managed install ignores it, so an
 * employee cannot point the extension elsewhere.
 */
async function config() {
  var raw = await managed();
  if (!raw.panelUrl && await devInstall()) {
    var local = await chrome.storage.local.get("devConfig");
    raw = Object.assign({}, local.devConfig || {}, raw);
  }
  return C.settings(raw);
}

function browserName() {
  var brands = (navigator.userAgentData && navigator.userAgentData.brands) || [];
  var pick = function (name) { return brands.filter(function (b) { return b.brand === name; })[0]; };
  var b = pick("Microsoft Edge") || pick("Google Chrome") || pick("Chromium");
  if (b) return (b.brand === "Microsoft Edge" ? "Edge" : b.brand === "Google Chrome" ? "Chrome" : "Chromium") + " " + b.version;
  var m = /(Edg|Chrome)\/(\d+)/.exec(navigator.userAgent || "");
  return m ? (m[1] === "Edg" ? "Edge " : "Chrome ") + m[2] : "Browser";
}

async function env() {
  var st = await chrome.storage.local.get("installId");
  var id = st.installId;
  if (!id) {
    id = "browser-" + crypto.randomUUID().slice(0, 8);
    await chrome.storage.local.set({ installId: id });
  }
  return { browser: browserName(), installId: id, now: Date.now() };
}

// ── queue ─────────────────────────────────────────────────────────────────
function withState(fn) {
  var run = lock.then(async function () {
    var st = (await chrome.storage.local.get("q")).q || C.emptyState();
    var out = await fn(st);
    await chrome.storage.local.set({ q: st });
    return out;
  });
  lock = run.catch(function () {});
  return run;
}

async function report(ev) {
  var added = await withState(function (st) { return C.enqueue(st, ev, Date.now()); });
  if (added) {
    // a short wait gathers a multi-file upload into one POST; the alarm catches the
    // case where the worker is stopped before the timer runs (min. 30 s when packed)
    chrome.alarms.create("cakra-soon", { when: Date.now() + 3000 });
    setTimeout(flush, 3000);
  }
}

async function flush() {
  var cfg = await config();
  if (!cfg.configured) return;
  for (var round = 0; round < 10; round++) {
    var items = await withState(function (st) { C.prune(st, Date.now()); return C.batch(st, Date.now()); });
    if (!items.length) return;
    var status = 0, retry = 0, error = "", accepted = 0;
    try {
      var res = await fetch(cfg.panelUrl + "/api/dlp/ingest", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-DLP-Token": cfg.ingestToken },
        body: JSON.stringify({ channel: "web", events: items.map(function (q) { return q.ev; }) }),
        credentials: "omit", cache: "no-store"
      });
      status = res.status;
      retry = parseInt(res.headers.get("Retry-After") || "0", 10) || 0;
      if (res.ok) accepted = ((await res.json().catch(function () { return {}; })) || {}).accepted || 0;
      else error = "HTTP " + status;
    } catch (e) {
      error = "Panel tidak terjangkau";
    }
    await withState(function (st) {
      C.settle(st, items, status, Date.now(), retry, error);
      st.accepted += accepted;
    });
    if (!(status >= 200 && status < 300)) return;
  }
}

/** Which settings a check result belongs to (no token stored, only a hash prefix). */
async function cfgKey(cfg) {
  var d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(cfg.panelUrl + "\n" + cfg.ingestToken));
  return Array.from(new Uint8Array(d).slice(0, 8)).map(function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
}

/** Token and panel check without sending an event: GET /api/dlp/browser/config. */
async function check() {
  var cfg = await config(), out = { ts: Date.now(), ok: false, error: "", key: await cfgKey(cfg) };
  if (!cfg.configured) {
    out.error = "Belum diatur oleh admin";
  } else {
    try {
      var res = await fetch(cfg.panelUrl + "/api/dlp/browser/config", {
        headers: { "X-DLP-Token": cfg.ingestToken }, credentials: "omit", cache: "no-store"
      });
      out.ok = res.ok;
      if (res.ok) {
        var body = await res.json();
        out.tenant = body.tenant || "";
      } else {
        out.error = res.status === 401 || res.status === 403 ? "Token ditolak panel" : "HTTP " + res.status;
      }
    } catch (e) {
      out.error = "Panel tidak terjangkau";
    }
  }
  await chrome.storage.local.set({ check: out });
  return out;
}

// ── events from pages ─────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener(function (msg, sender, reply) {
  if (!msg || sender.id !== chrome.runtime.id) return false;
  if (msg.t === "cfg") {
    config().then(function (cfg) {
      reply(!cfg.configured || C.ignored(cfg, msg.url) ? { off: true } : {
        monitorUploads: cfg.monitorUploads, monitorText: cfg.monitorText,
        hashMaxMB: cfg.hashMaxMB, scanMaxMB: cfg.scanMaxMB
      });
    });
    return true;
  }
  if (msg.t === "status") {
    (async function () {
      var cfg = await config(), s = await chrome.storage.local.get(["q", "check"]);
      var chk = s.check;
      // no result yet, or one made for other settings: check now
      if (!chk || chk.key !== await cfgKey(cfg)) chk = await check();
      var st = s.q || C.emptyState();
      reply({
        version: C.VERSION, configured: cfg.configured, panel: cfg.panelUrl ? C.hostOf(cfg.panelUrl) : "",
        queued: st.queue.length, lastOk: st.lastOk, lastError: st.lastError, check: chk
      });
    })();
    return true;
  }
  if (!sender.tab) return false;
  (async function () {
    var cfg = await config();
    if (!cfg.configured || C.ignored(cfg, msg.url)) return;
    var e = await env();
    if (msg.t === "upload" && cfg.monitorUploads && msg.file) {
      await report(C.uploadEvent(cfg, e, msg.file, msg.url, String(msg.how || "")));
    } else if (msg.t === "text" && cfg.monitorText && msg.found && msg.found.hit) {
      await report(C.textEvent(cfg, e, msg.found, msg.url, String(msg.how || "")));
    }
  })();
  return false;
});

// ── downloads ─────────────────────────────────────────────────────────────
chrome.downloads.onChanged.addListener(function (delta) {
  if (!delta.state || delta.state.current !== "complete") return;
  chrome.downloads.search({ id: delta.id }, async function (items) {
    var item = items && items[0];
    if (!item || item.byExtensionId) return;
    var cfg = await config();
    if (!cfg.configured || !cfg.monitorDownloads || C.ignored(cfg, item.finalUrl || item.url)) return;
    await report(C.downloadEvent(cfg, await env(), item));
  });
});

// ── timers ────────────────────────────────────────────────────────────────
chrome.alarms.onAlarm.addListener(function (a) {
  if (a.name === CHECK_ALARM) check();
  else flush();
});

function setup() {
  chrome.alarms.create(FLUSH_ALARM, { periodInMinutes: 1 });
  chrome.alarms.create(CHECK_ALARM, { periodInMinutes: 360, delayInMinutes: 360 });
  check().then(flush);
}
chrome.runtime.onInstalled.addListener(setup);
chrome.runtime.onStartup.addListener(setup);
chrome.storage.onChanged.addListener(function (changes, area) {
  if (area === "managed" || (area === "local" && changes.devConfig)) {
    installType = null;
    check().then(flush);
  }
});
