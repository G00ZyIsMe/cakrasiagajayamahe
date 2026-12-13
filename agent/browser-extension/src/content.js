/*
 * Runs in every page and frame. Watches what the employee hands to the page:
 *   - files: file picker (change), drag and drop (drop), paste of files (paste);
 *   - text: pasted text, and text sent through a form, Enter in a chat box or a
 *     click on a send button, checked with the same detectors as the server.
 * Reports only: nothing is blocked, no page is changed, nothing is shown.
 * Raw text never leaves this script; files are read only to hash and scan them.
 */
(function () {
  "use strict";
  if (window.__cakraDlp) return;
  window.__cakraDlp = true;

  var D = self.CakraDetect, X = self.CakraExtract, C = self.CakraCore;
  var cfg = null;                  // {monitorUploads, monitorText, hashMaxMB, scanMaxMB}
  var seenText = new Map();        // masked evidence -> time, so paste + send count once
  var seenFiles = new WeakSet();   // the same File object reported once
  var edited = new Set();          // editable elements typed into since the last check
  var TEXT_REPEAT_MS = 10 * 60 * 1000;
  var MB = 1024 * 1024;

  // Only real user actions count: a web page can dispatch synthetic events.
  function trusted(e) { return !!e && e.isTrusted === true; }

  // At most 60 reports per minute per page, however many events arrive.
  var sentAt = [];
  function send(msg) {
    var now = Date.now();
    while (sentAt.length && now - sentAt[0] > 60000) sentAt.shift();
    if (sentAt.length >= 60) return;
    sentAt.push(now);
    try { chrome.runtime.sendMessage(msg).catch(function () {}); } catch (e) { /* extension reloaded */ }
  }

  function ready() {
    if (cfg) return Promise.resolve(cfg);
    return chrome.runtime.sendMessage({ t: "cfg", url: location.href }).then(function (c) {
      cfg = c || { off: true };
      return cfg;
    }).catch(function () { return { off: true }; });
  }

  async function sha256(bytes) {
    if (self.crypto && crypto.subtle) {
      var d = await crypto.subtle.digest("SHA-256", bytes);
      return Array.from(new Uint8Array(d)).map(function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
    }
    return C.sha256Hex(bytes);
  }

  async function describeFile(file) {
    var out = { name: file.name || "file", size: file.size, type: file.type || "" };
    var needHash = file.size <= cfg.hashMaxMB * MB;
    var needScan = file.size <= cfg.scanMaxMB * MB && X.kind(out.name) !== "";
    if (!needHash && !needScan) return out;
    try {
      var bytes = new Uint8Array(await file.arrayBuffer());
      if (needHash) out.sha256 = await sha256(bytes);
      if (needScan) {
        var found = D.inspect(await X.fileText(out.name, bytes));
        if (found.hit) out.found = found;
      }
    } catch (e) { /* unreadable file: name and size still go out */ }
    return out;
  }

  async function onFiles(list, how) {
    var c = await ready();
    if (c.off || !c.monitorUploads || !list || !list.length) return;
    var files = Array.prototype.slice.call(list, 0, 50).filter(function (f) {
      if (seenFiles.has(f)) return false;
      seenFiles.add(f);
      return true;
    });
    for (var i = 0; i < files.length; i++) {
      send({ t: "upload", how: how, url: location.href, file: await describeFile(files[i]) });
    }
  }

  async function onText(text, how) {
    if (!text || text.length < 8) return;
    var c = await ready();
    if (c.off || !c.monitorText) return;
    var found = D.inspect(text);
    if (!found.hit) return;
    var now = Date.now();
    var last = seenText.get(found.evidence);
    if (last && now - last < TEXT_REPEAT_MS) return;
    seenText.set(found.evidence, now);
    send({ t: "text", how: how, url: location.href, found: found });
  }

  function editable(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.isContentEditable) return true;
    if (el.tagName === "TEXTAREA") return true;
    if (el.tagName !== "INPUT") return false;
    // passwords typed into a login form are expected; hidden fields are not typed
    return !/^(password|hidden|file|checkbox|radio|submit|button|image|reset|range|color)$/i.test(el.type || "text");
  }

  function textOf(el) {
    if (!el) return "";
    if (el.isContentEditable) return el.innerText || el.textContent || "";
    return el.value || "";
  }

  function checkEdited(how) {
    var parts = [];
    edited.forEach(function (el) { if (el.isConnected) parts.push(textOf(el)); });
    edited.clear();
    onText(parts.join("\n"), how);
  }

  function root(el) {
    // the editable host of a node inside a contenteditable area
    while (el && el.nodeType === 1 && el.parentElement && el.parentElement.isContentEditable) el = el.parentElement;
    return el;
  }

  // ── files ─────────────────────────────────────────────────────────────
  document.addEventListener("change", function (e) {
    if (!trusted(e)) return;
    var t = e.target;
    if (t && t.tagName === "INPUT" && t.type === "file" && t.files) onFiles(t.files, "input");
  }, true);

  window.addEventListener("drop", function (e) {
    if (!trusted(e)) return;
    var dt = e.dataTransfer;
    if (dt && dt.files && dt.files.length) onFiles(dt.files, "drop");
  }, true);

  document.addEventListener("paste", function (e) {
    if (!trusted(e)) return;
    var cd = e.clipboardData;
    if (!cd) return;
    if (cd.files && cd.files.length) onFiles(cd.files, "paste");
    if (editable(e.target) || (e.target && e.target.isContentEditable)) onText(cd.getData("text/plain"), "paste");
  }, true);

  // ── typed text ────────────────────────────────────────────────────────
  document.addEventListener("input", function (e) {
    if (!trusted(e)) return;
    var t = e.target && e.target.isContentEditable ? root(e.target) : e.target;
    if (editable(t)) edited.add(t);
  }, true);

  document.addEventListener("submit", function (e) {
    if (!trusted(e)) return;
    var form = e.target, parts = [];
    if (!form || !form.elements) return;
    Array.prototype.forEach.call(form.elements, function (el) { if (editable(el)) parts.push(textOf(el)); });
    form.querySelectorAll("[contenteditable=''],[contenteditable=true]").forEach(function (el) { parts.push(textOf(el)); });
    edited.clear();
    onText(parts.join("\n"), "submit");
  }, true);

  document.addEventListener("keydown", function (e) {
    if (!trusted(e)) return;
    if (e.key !== "Enter" || e.shiftKey || e.isComposing) return;
    var t = e.target && e.target.isContentEditable ? root(e.target) : e.target;
    if (editable(t) && edited.size) checkEdited("enter");
  }, true);

  document.addEventListener("click", function (e) {
    if (!trusted(e)) return;
    if (!edited.size) return;
    var b = e.target && e.target.closest && e.target.closest("button,[role=button],input[type=submit],input[type=button]");
    if (b) checkEdited("click");
  }, true);
})();
