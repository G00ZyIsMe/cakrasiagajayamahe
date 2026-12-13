/*
 * Pure logic of the Cakra browser extension: settings, URL cleaning, event shape,
 * offline queue with backoff and dedup. No chrome.* calls here, so node can test it.
 * Loaded by the service worker (importScripts) and by node (require).
 */
(function (root) {
  "use strict";

  var VERSION = "1.0.0";
  var QUEUE_MAX = 2000;            // events kept while the panel cannot be reached
  var BATCH_MAX = 200;             // events per POST
  var SENT_TTL = 6 * 3600 * 1000;  // same window as the server duplicate filter
  var SENT_MAX = 5000;
  var BACKOFF_BASE = 30 * 1000;
  var BACKOFF_MAX = 30 * 60 * 1000;
  var RATE_WINDOW = 10 * 60 * 1000;  // new events accepted per window, so a page that
  var RATE_MAX = 300;              // forges events cannot flood the queue or the panel
  var AUTH_WAIT = 15 * 60 * 1000;  // token refused: retry slowly, nothing else helps

  var DEFAULTS = {
    panelUrl: "", ingestToken: "", deviceName: "", userName: "",
    monitorUploads: true, monitorDownloads: true, monitorText: true,
    hashMaxMB: 32, scanMaxMB: 8,
    ignoreDomains: [],
    nameKeywords: ["gaji", "payroll", "salary", "slip", "nasabah", "customer", "pelanggan",
      "rahasia", "confidential", "password", "kredensial", "nik", "ktp", "npwp", "rekening"]
  };

  // Where an upload lands, by host. Personal services first: they leave every control.
  var PROVIDERS = [
    ["drive.google.com", "Google Drive"], ["docs.google.com", "Google Docs"],
    ["mail.google.com", "Gmail"], ["onedrive.live.com", "OneDrive (pribadi)"],
    ["1drv.ms", "OneDrive (pribadi)"], ["sharepoint.com", "OneDrive / SharePoint"],
    ["outlook.live.com", "Outlook.com"], ["outlook.office.com", "Outlook 365"],
    ["outlook.office365.com", "Outlook 365"], ["dropbox.com", "Dropbox"],
    ["dropboxusercontent.com", "Dropbox"], ["mail.yahoo.com", "Yahoo Mail"],
    ["web.whatsapp.com", "WhatsApp Web"], ["web.telegram.org", "Telegram Web"],
    ["wetransfer.com", "WeTransfer"], ["mega.nz", "MEGA"], ["box.com", "Box"],
    ["icloud.com", "iCloud"], ["mediafire.com", "MediaFire"], ["gofile.io", "Gofile"],
    ["pastebin.com", "Pastebin"], ["chatgpt.com", "ChatGPT"], ["claude.ai", "Claude"],
    ["gemini.google.com", "Gemini"], ["proton.me", "Proton"]
  ];

  function toBool(v, d) { return typeof v === "boolean" ? v : d; }
  function toNum(v, d, lo, hi) { v = Number(v); return isFinite(v) ? Math.min(hi, Math.max(lo, v)) : d; }
  function toList(v) {
    if (typeof v === "string") v = v.split(/[,\s]+/);
    return Array.isArray(v) ? v.map(function (x) { return String(x).trim().toLowerCase(); })
      .filter(Boolean).slice(0, 200) : [];
  }

  /** Settings from enterprise policy, checked and with defaults. */
  function settings(raw) {
    raw = raw || {};
    var url = String(raw.panelUrl || "").trim().replace(/\/+$/, "");
    if (!/^https?:\/\/[^\s/]+/i.test(url)) url = "";
    // The token travels with every request: plain http only to this PC itself.
    if (/^http:/i.test(url) && !/^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(hostOf(url))) url = "";
    var s = {
      panelUrl: url,
      ingestToken: String(raw.ingestToken || "").trim(),
      deviceName: String(raw.deviceName || "").trim().slice(0, 128),
      userName: String(raw.userName || "").trim().slice(0, 256),
      monitorUploads: toBool(raw.monitorUploads, DEFAULTS.monitorUploads),
      monitorDownloads: toBool(raw.monitorDownloads, DEFAULTS.monitorDownloads),
      monitorText: toBool(raw.monitorText, DEFAULTS.monitorText),
      hashMaxMB: toNum(raw.hashMaxMB, DEFAULTS.hashMaxMB, 0, 512),
      scanMaxMB: toNum(raw.scanMaxMB, DEFAULTS.scanMaxMB, 0, 64),
      ignoreDomains: toList(raw.ignoreDomains),
      nameKeywords: raw.nameKeywords === undefined ? DEFAULTS.nameKeywords.slice() : toList(raw.nameKeywords)
    };
    s.configured = !!(s.panelUrl && s.ingestToken);
    return s;
  }

  function hostOf(url) {
    var m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@\/?#]*@)?(\[[^\]]+\]|[^:\/?#]+)/i.exec(String(url || ""));
    return m ? m[1].toLowerCase() : "";
  }

  function originOf(url) {
    var m = /^([a-z][a-z0-9+.-]*):\/\/(?:[^@\/?#]*@)?([^\/?#]+)/i.exec(String(url || ""));
    if (!m) return "";
    var scheme = m[1].toLowerCase(), hp = m[2].toLowerCase();
    var def = { http: ":80", https: ":443" }[scheme];
    if (def && hp.slice(-def.length) === def) hp = hp.slice(0, -def.length);
    return scheme + "://" + hp;
  }

  function hostMatches(host, domain) {
    return !!host && !!domain && (host === domain || host.slice(-domain.length - 1) === "." + domain);
  }

  /**
   * URL without query, fragment and user:password: download links and upload
   * endpoints often carry tokens there. blob: and data: become the page origin.
   */
  function cleanUrl(url) {
    var u = String(url || "").trim();
    if (!u) return "";
    if (/^(blob|filesystem):/i.test(u)) u = u.replace(/^[a-z]+:/i, "");
    if (/^data:/i.test(u)) return "data:";
    var m = /^([a-z][a-z0-9+.-]*:\/\/)(?:[^@\/?#]*@)?([^?#]*)/i.exec(u);
    return m ? (m[1] + m[2]).slice(0, 1024) : "";
  }

  function provider(host) {
    for (var i = 0; i < PROVIDERS.length; i++) if (hostMatches(host, PROVIDERS[i][0])) return PROVIDERS[i][1];
    return "";
  }

  function ignored(cfg, url) {
    var host = hostOf(url);
    if (!host) return false;
    if (cfg.panelUrl && originOf(url) === originOf(cfg.panelUrl)) return true;  // our own panel
    return cfg.ignoreDomains.some(function (d) { return hostMatches(host, d); });
  }

  function nameKeyword(cfg, name) {
    var n = String(name || "").toLowerCase();
    for (var i = 0; i < cfg.nameKeywords.length; i++) {
      var k = cfg.nameKeywords[i];
      if (k && new RegExp("(^|[^a-z])" + k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "([^a-z]|$)").test(n)) return k;
    }
    return "";
  }

  function baseName(path) {
    var p = String(path || "");
    return p.slice(Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\")) + 1);
  }

  function common(cfg, env) {
    var ev = {
      ts: Math.round((env.now || Date.now()) / 1000),
      host: cfg.deviceName || env.installId || "",
      action: "report",
      origin_app: env.browser || "Browser",
      vendor: "cakra-browser/" + VERSION
    };
    if (cfg.userName) ev.user = cfg.userName;
    return ev;
  }

  function addFindings(ev, found) {
    if (found && found.hit) {
      ev.validators = found.validators;
      ev.match_count = found.match_count;
      ev.data_class = found.data_class;
      ev.evidence = found.evidence;
    }
    return ev;
  }

  /**
   * A file handed to a web page (file picker, drag and drop, paste).
   * file = {name, size, type, sha256, found}; how = input | drop | paste.
   */
  function uploadEvent(cfg, env, file, pageUrl, how) {
    var url = cleanUrl(pageUrl), host = hostOf(url), prov = provider(host);
    var key = nameKeyword(cfg, file.name);
    var ev = common(cfg, env);
    ev.policy = file.found && file.found.hit ? "BROWSER-UPLOAD-SENSITIVE" : "BROWSER-UPLOAD";
    ev.severity = file.found && file.found.hit ? "high" : (key ? "medium" : "low");
    ev.activity = "upload";
    ev.url = url;
    ev.path = String(file.name || "").slice(0, 255);
    ev.bytes = Math.max(0, Number(file.size) || 0);
    ev.origin_type = "local";
    ev.origin_path = ev.path;
    ev.subject = "Upload (" + how + ")" + (key ? ", nama file berisi '" + key + "'" : "");
    if (prov) ev.dest_provider = prov;
    if (/^[0-9a-f]{64}$/.test(file.sha256 || "")) ev.sha256 = file.sha256;
    return addFindings(ev, file.found);
  }

  /** A finished download, from chrome.downloads (DownloadItem). */
  function downloadEvent(cfg, env, item) {
    var src = cleanUrl(item.finalUrl || item.url), name = baseName(item.filename);
    var key = nameKeyword(cfg, name);
    var ev = common(cfg, env);
    ev.policy = "BROWSER-DOWNLOAD";
    ev.severity = key ? "medium" : "low";
    ev.activity = "download";
    ev.url = src;
    ev.origin_type = "web";
    ev.origin_url = src;
    if (item.referrer) ev.referrer_url = cleanUrl(item.referrer);
    ev.path = String(item.filename || name).slice(0, 1024);
    ev.bytes = Math.max(0, Number(item.fileSize || item.totalBytes) || 0);
    ev.subject = "Unduhan" + (item.mime ? " " + String(item.mime).slice(0, 80) : "") +
      (key ? ", nama file berisi '" + key + "'" : "");
    if (item.startTime) {
      var t = Date.parse(item.startTime);
      if (isFinite(t)) ev.ts = Math.round(t / 1000);
    }
    return ev;
  }

  /** Sensitive text pasted or typed into a page and sent. how = paste | submit | enter | click. */
  function textEvent(cfg, env, found, pageUrl, how) {
    var url = cleanUrl(pageUrl), prov = provider(hostOf(url));
    var ev = common(cfg, env);
    ev.policy = "BROWSER-TEXT-SENSITIVE";
    ev.severity = "high";
    ev.activity = "send";
    ev.url = url;
    ev.origin_type = how === "paste" ? "clipboard" : "app";
    ev.subject = how === "paste" ? "Teks sensitif ditempel ke halaman" : "Teks sensitif dikirim lewat form";
    if (prov) ev.dest_provider = prov;
    return addFindings(ev, found);
  }

  /** Identity of an event for dedup: same action on the same thing. */
  function eventKey(ev) {
    return [ev.activity, ev.host, ev.user || "", ev.url, ev.path || "", ev.sha256 || "",
      ev.evidence || "", ev.activity === "download" ? ev.ts : ""].join("|");
  }

  // ── queue ───────────────────────────────────────────────────────────────
  function emptyState() {
    return { queue: [], sent: {}, failures: 0, nextTry: 0, dropped: 0, deduped: 0,
      lastOk: 0, lastError: "", lastStatus: 0, accepted: 0 };
  }

  /** Add one event unless it is queued or was sent in the last hours. */
  function enqueue(st, ev, now) {
    var k = eventKey(ev);
    var r = st.rate;
    if (!r || typeof r.start !== "number" || now - r.start >= RATE_WINDOW || now < r.start) r = st.rate = { start: now, n: 0 };
    if ((st.sent[k] && now - st.sent[k] < SENT_TTL) ||
        st.queue.some(function (q) { return q.k === k; })) {
      st.deduped++;
      return false;
    }
    if (r.n >= RATE_MAX) { st.dropped++; return false; }
    r.n++;
    st.queue.push({ k: k, ev: ev });
    while (st.queue.length > QUEUE_MAX) { st.queue.shift(); st.dropped++; }
    return true;
  }

  function batch(st, now) {
    if (!st.queue.length || now < st.nextTry) return [];
    return st.queue.slice(0, BATCH_MAX);
  }

  function backoff(failures, retryAfterSec) {
    var ms = Math.min(BACKOFF_MAX, BACKOFF_BASE * Math.pow(2, Math.max(0, failures - 1)));
    ms = Math.round(ms * (0.8 + Math.random() * 0.4));
    if (retryAfterSec > 0) ms = Math.max(ms, retryAfterSec * 1000);
    return ms;
  }

  /**
   * Result of one POST of `sent` items. status 0 = network error.
   * 2xx: done. 400/413/422: the batch itself is bad, drop it (would fail forever).
   * 401/403: token problem, keep and wait long. 429/5xx/network: keep, back off.
   */
  function settle(st, sent, status, now, retryAfterSec, error) {
    st.lastStatus = status;
    var keys = {};
    sent.forEach(function (q) { keys[q.k] = 1; });
    var done = status >= 200 && status < 300;
    var bad = status === 400 || status === 413 || status === 422;
    if (done || bad) {
      st.queue = st.queue.filter(function (q) { return !keys[q.k]; });
      if (done) sent.forEach(function (q) { st.sent[q.k] = now; });
      else st.dropped += sent.length;
    }
    if (done) {
      st.failures = 0; st.nextTry = 0; st.lastOk = now; st.lastError = "";
      return;
    }
    st.failures++;
    st.lastError = error || ("HTTP " + status);
    if (bad) { st.nextTry = 0; return; }
    st.nextTry = now + ((status === 401 || status === 403) ? AUTH_WAIT : backoff(st.failures, retryAfterSec));
  }

  function prune(st, now) {
    var keys = Object.keys(st.sent);
    keys.forEach(function (k) { if (now - st.sent[k] >= SENT_TTL) delete st.sent[k]; });
    keys = Object.keys(st.sent);
    if (keys.length > SENT_MAX) {
      keys.sort(function (a, b) { return st.sent[a] - st.sent[b]; })
        .slice(0, keys.length - SENT_MAX).forEach(function (k) { delete st.sent[k]; });
    }
  }

  // ── SHA-256 for pages without crypto.subtle (plain http) ─────────────────
  var K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];

  function sha256Hex(bytes) {
    var len = bytes.length, total = ((len + 9 + 63) >> 6) << 6;
    var b = new Uint8Array(total);
    b.set(bytes); b[len] = 0x80;
    var bits = len * 8;
    for (var i = 0; i < 8; i++) b[total - 1 - i] = i < 4 ? (bits >>> (8 * i)) & 0xff : Math.floor(bits / Math.pow(2, 8 * i)) & 0xff;
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var w = new Int32Array(64);
    for (var off = 0; off < total; off += 64) {
      for (var t = 0; t < 16; t++) w[t] = (b[off + 4 * t] << 24) | (b[off + 4 * t + 1] << 16) | (b[off + 4 * t + 2] << 8) | b[off + 4 * t + 3];
      for (t = 16; t < 64; t++) {
        var x = w[t - 15], y = w[t - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
      }
      var a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (t = 0; t < 64; t++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var t1 = (hh + S1 + ((e & f) ^ (~e & g)) + K[t] + w[t]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var t2 = (S0 + ((a & bb) ^ (a & c) ^ (bb & c))) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + bb) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }
    return h.map(function (v) { return ("00000000" + (v >>> 0).toString(16)).slice(-8); }).join("");
  }

  var api = {
    VERSION: VERSION, DEFAULTS: DEFAULTS, QUEUE_MAX: QUEUE_MAX, BATCH_MAX: BATCH_MAX,
    SENT_TTL: SENT_TTL, RATE_MAX: RATE_MAX, RATE_WINDOW: RATE_WINDOW, AUTH_WAIT: AUTH_WAIT,
    settings: settings, hostOf: hostOf, cleanUrl: cleanUrl, provider: provider, ignored: ignored,
    nameKeyword: nameKeyword, uploadEvent: uploadEvent, downloadEvent: downloadEvent,
    textEvent: textEvent, eventKey: eventKey, emptyState: emptyState, enqueue: enqueue,
    batch: batch, settle: settle, backoff: backoff, prune: prune, sha256Hex: sha256Hex
  };
  root.CakraCore = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : globalThis);
