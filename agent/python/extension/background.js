// Cakra DLP Browser Guard — background service worker.
//
// Bridges content scripts to the native host via chrome.runtime
// .sendNativeMessage. The native host name must match the manifest installed
// by Install-PythonAgent.ps1 / the registry key under
//   HKCU\Software\Google\Chrome\NativeMessagingHosts\com.cakra.dlp
//   HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.cakra.dlp
// Firefox: browser_specific_settings + native manifest path under
//   HKCU\Software\Mozilla\NativeMessagingHosts\com.cakra.dlp

const CAKRA_HOST = "com.cakra.dlp";

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.cakra_guard) { return false; }
  let payload = msg.cakra_guard;
  // Native messaging cannot carry our wrapper; pass the guard payload through
  // verbatim and attach the extension origin so the host can allowlist us.
  payload.origin = chrome.runtime.id ? ("chrome-extension://" + chrome.runtime.id)
                                     : "";
  try {
    chrome.runtime.sendNativeMessage(CAKRA_HOST, payload, (resp) => {
      if (chrome.runtime.lastError) {
        // Host missing/misconfigured: report audit_only so the caller never
        // mistakes a dead host for a blocked upload (fail visible, never hidden).
        sendResponse({
          v: 1,
          request_id: payload.request_id || "",
          action: "audit_only",
          reason: "native_host_unavailable: " + chrome.runtime.lastError.message,
          policy_id: "",
          incident_id: "",
          retry_after_ms: 0,
        });
        return;
      }
      sendResponse(resp || {
        v: 1,
        request_id: payload.request_id || "",
        action: "audit_only",
        reason: "native_host_empty_response",
        policy_id: "",
        incident_id: "",
        retry_after_ms: 0,
      });
    });
  } catch (err) {
    sendResponse({
      v: 1,
      request_id: payload.request_id || "",
      action: "audit_only",
      reason: "native_host_error: " + String(err),
      policy_id: "",
      incident_id: "",
      retry_after_ms: 0,
    });
  }
  return true; // async sendResponse
});
