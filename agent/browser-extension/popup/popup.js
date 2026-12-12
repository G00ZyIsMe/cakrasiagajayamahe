(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  function when(ms) { return ms ? new Date(ms).toLocaleString("id-ID") : "Belum ada"; }
  chrome.runtime.sendMessage({ t: "status" }).then(function (s) {
    s = s || {};
    $("ver").textContent = s.version || "";
    $("panel").textContent = s.panel || "Belum diatur";
    $("queued").textContent = String(s.queued || 0);
    $("last").textContent = when(s.lastOk);
    var st = $("state"), chk = s.check || {};
    if (!s.configured) { st.textContent = "Belum diatur oleh admin"; st.className = "bad"; }
    else if (s.lastError) { st.textContent = "Gagal kirim: " + s.lastError + " (dicoba lagi otomatis)"; st.className = "bad"; }
    else if (chk.ok) { st.textContent = "Terhubung"; st.className = "ok"; }
    else { st.textContent = chk.error || "Belum dicek"; st.className = chk.error ? "bad" : ""; }
  });
})();
