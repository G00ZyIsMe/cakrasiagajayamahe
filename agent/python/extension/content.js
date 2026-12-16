// Cakra DLP Browser Guard — content script.
//
// Intercepts file-selection and form-submit moments and asks the background
// worker (which talks to the native host) whether the upload may proceed.
// The whole file body never crosses the extension boundary: the host reads
// the path itself; we send only name/size/mime plus a small sample for files
// the browser won't expose a path for.
//
// File inputs: we cannot read the local path in a sandboxed content script
// (browser security), so we read a bounded sample of the file via
// File.slice() and let the host decide. Full-path inspection happens when
// the native host resolves the name to a sync-folder path.

const CAKRA_SAMPLE_BYTES = 262144; // 256 KiB cap, matches host MAX_SAMPLE_BYTES
const CAKRA_GUARD_TIMEOUT_MS = 2500;

function cakraUuid() {
  return ([1e7] + -1e3 + -4e3 + -8e3 + -1e11).replace(/[018]/g, c =>
    (c ^ crypto.getRandomValues(new Uint8Array(1))[0] & 15 >> c / 4)
      .toString(16));
}

function cakraSampleFile(file) {
  return new Promise((resolve) => {
    const blob = file.slice(0, CAKRA_SAMPLE_BYTES);
    const reader = new FileReader();
    reader.onload = () => {
      const buf = new Uint8Array(reader.result);
      let bin = "";
      const chunk = 8192;
      for (let i = 0; i < buf.length; i += chunk) {
        bin += String.fromCharCode.apply(null, buf.subarray(i, i + chunk));
      }
      resolve(btoa(bin));
    };
    reader.onerror = () => resolve("");
    reader.readAsArrayBuffer(blob);
  });
}

function cakraAskHost(payload) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), CAKRA_GUARD_TIMEOUT_MS);
    chrome.runtime.sendMessage({ cakra_guard: payload }, (resp) => {
      clearTimeout(timer);
      if (chrome.runtime.lastError) { resolve(null); return; }
      resolve(resp || null);
    });
  });
}

async function cakraCheckFiles(files, trigger, pageUrl) {
  const results = [];
  for (const file of files) {
    const sample = await cakraSampleFile(file);
    const decision = await cakraAskHost({
      v: 1,
      request_id: cakraUuid(),
      event: "before_upload",
      page_url: pageUrl,
      trigger: trigger,
      file: {
        path: "",               // sandboxed: host resolves by name if possible
        name: file.name || "",
        size: file.size || 0,
        mime: file.type || "",
      },
      sample_b64: sample,
    });
    results.push({ name: file.name, decision });
    if (decision && decision.action === "block") {
      return { blocked: true, results };
    }
  }
  return { blocked: false, results };
}

function cakraShowBlock(reason) {
  const box = document.createElement("div");
  box.style.cssText = [
    "position:fixed", "z-index:2147483647", "top:0", "left:0", "right:0",
    "background:#8b0000", "color:#fff", "padding:12px 16px",
    "font:14px/1.4 sans-serif",
  ].join(";");
  box.textContent = "Cakra DLP: upload diblokir — " + (reason || "kebijakan data");
  document.documentElement.appendChild(box);
}

// --- form submit with file inputs ----------------------------------------
// CAKRA-71: "already checked" lives in the content script's own world. A DOM
// attribute (form.dataset) could be set by the page itself to skip the check.
const cakraChecked = new WeakSet();
document.addEventListener("submit", (ev) => {
  const form = ev.target;
  if (!form || cakraChecked.has(form)) { cakraChecked.delete(form); return; }
  const inputs = form.querySelectorAll('input[type="file"]');
  const files = [];
  inputs.forEach((inp) => { for (const f of (inp.files || [])) files.push(f); });
  if (!files.length) { return; }
  ev.preventDefault();
  ev.stopPropagation();
  cakraCheckFiles(files, "submit", location.href).then((out) => {
    if (out.blocked) {
      const reason = (out.results[0] && out.results[0].decision
                      && out.results[0].decision.reason) || "";
      cakraShowBlock(reason);
      return;
    }
    cakraChecked.add(form);
    if (typeof form.requestSubmit === "function") {
      form.requestSubmit();
    } else {
      form.submit();
    }
  });
}, true);

// --- drag/drop & paste onto file dropzones --------------------------------
document.addEventListener("drop", (ev) => {
  const files = ev.dataTransfer ? Array.from(ev.dataTransfer.files || []) : [];
  if (!files.length) { return; }
  ev.preventDefault();
  ev.stopPropagation();
  cakraCheckFiles(files, "drop", location.href).then((out) => {
    if (out.blocked) {
      const reason = (out.results[0] && out.results[0].decision
                      && out.results[0].decision.reason) || "";
      cakraShowBlock(reason);
    }
  });
}, true);
