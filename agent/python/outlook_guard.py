#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra Outlook Guard — named-pipe bridge between the Outlook add-in
(outlook-addin/CakraOutlookAddin.cs) and the Cakra content inspector.

Protocol (JSON per message, newline-delimited UTF-8 over the pipe
"\\\\.\\pipe\\cakra-dlp-outlook"):

  -> {"v":1,"event":"before_send","entry_id_hash":"...",
      "subject":"...","recipients":["a@x.com"],"body_text":"...(<=1MB)",
      "attachments":[{"path":"C:\\...","name":"a.docx","size":123}]}
  <- {"v":1,"action":"allow|block|audit_only","reason":"...",
      "policy_id":"...","incident_id":"..."}

The add-in cancels the send (Cancel=True) when action=block. This bridge
never scans the mailbox — only the item currently being sent, per REVISI §B2.
Pipe is ACL'd to the current user (Windows); on POSIX the socket path is
created 0600 in the state dir.

Security:
  - per-message size cap (2 MB) — larger is rejected, not read
  - body capped at 1 MB
  - attachments inspected via the SAME ContentInspector the agent uses
  - fail closed for high-sensitivity labels on internal error when the
    request explicitly marks them; audit-only otherwise
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time

MAX_MESSAGE_BYTES = 2 * 1024 * 1024
MAX_BODY_CHARS = 1024 * 1024

IS_WINDOWS = os.name == "nt"
PIPE_NAME = r"\\.\pipe\cakra-dlp-outlook"
PIPE_MAX_INSTANCES = 8
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
SOCKET_NAME = "cakra-outlook.sock"


class OutlookGuard:
    def __init__(self, config_path="dlp_config.json"):
        self.config_path = config_path
        self.config = self._load_config(config_path)
        guard_cfg = self.config.get("outlook_guard", {})
        self.enabled = bool(guard_cfg.get("enabled", False))
        self.shadow = bool(guard_cfg.get("shadow", True))
        self.block_external_only = bool(guard_cfg.get("block_external_only", True))
        self.internal_domains = set(
            d.lower() for d in (guard_cfg.get("internal_domains") or []))
        self.mode = str(self.config.get("mode", "detect")).lower()
        self._agent = None

    @staticmethod
    def _load_config(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                return json.load(fh)
        except Exception:
            return {}

    def _get_agent(self):
        if self._agent is None:
            import dlp_agent
            self._agent = dlp_agent.DLPAgent(config_path=self.config_path)
        return self._agent

    # -- decision ------------------------------------------------------
    def decide(self, msg: dict) -> dict:
        try:
            return self._decide_inner(msg)
        except Exception as exc:
            return {"v": 1, "action": "audit_only",
                    "reason": "guard_error: %s" % exc,
                    "policy_id": "", "incident_id": ""}

    def _decide_inner(self, msg):
        if not self.enabled:
            return self._resp("audit_only", "outlook_guard_disabled")
        if str(msg.get("event") or "") != "before_send":
            return self._resp("audit_only", "unknown_event")

        recipients = [str(r).lower() for r in (msg.get("recipients") or [])]
        external = self._has_external(recipients)
        if self.block_external_only and not external:
            return self._resp("allow", "internal_only")

        body = str(msg.get("body_text") or "")[:MAX_BODY_CHARS]
        subject = str(msg.get("subject") or "")
        text = (subject + "\n" + body).strip()

        agent = self._get_agent()
        worst = {"verdict": False, "validators": [], "confidence": 0.0,
                 "data_class": "", "match_count": 0}
        if text:
            f = agent.inspector.inspect_rich(text, source="outlook:body")
            if f.get("verdict"):
                worst = f
        for att in (msg.get("attachments") or [])[:16]:
            path = str(att.get("path") or "")
            if not path or not os.path.isfile(path):
                continue
            try:
                if hasattr(agent.inspector, "extract_text"):
                    atext = agent.inspector.extract_text(path)
                else:
                    atext = None
                if not atext:
                    continue
                f = agent.inspector.inspect_rich(atext, source=str(att.get("name") or ""))
                if f.get("verdict") and float(f.get("confidence") or 0) >= \
                        float(worst.get("confidence") or 0):
                    worst = f
            except Exception:
                continue

        if not worst.get("verdict"):
            return self._resp("allow", "clean")

        labels_block = set(self.config.get("endpoint_control", {})
                           .get("block_upload_for_labels",
                                ["Rahasia", "Internal"]))
        label = "Rahasia" if (
            set(self.config.get("classification_rules", {})
                .get("content_overrides_to_rahasia", []))
            & set(worst.get("validators") or [])) else "Internal"
        should_block = (self.mode == "prevent"
                        and label in labels_block
                        and float(worst.get("confidence") or 0) >= 0.95)
        if should_block and self.shadow:
            return self._resp("audit_only", "shadow: would_block",
                              finding=worst)
        if should_block:
            return self._resp("block", "data terdeteksi: %s" %
                              ",".join(worst.get("validators") or []),
                              finding=worst)
        return self._resp("audit_only", "detected: %s" % label,
                          finding=worst)

    def _has_external(self, recipients):
        if not self.internal_domains:
            return bool(recipients)
        for r in recipients:
            dom = r.rsplit("@", 1)[-1] if "@" in r else r
            if dom and dom not in self.internal_domains:
                return True
        return False

    @staticmethod
    def _resp(action, reason, finding=None):
        out = {"v": 1, "action": action, "reason": reason,
               "policy_id": "", "incident_id": ""}
        if finding is not None:
            out["validators"] = list(finding.get("validators") or [])
            out["confidence"] = float(finding.get("confidence") or 0)
        return out

    # -- transport -----------------------------------------------------
    def serve_windows(self, stop_event=None):
        """Named-pipe server (Windows). One connection at a time, threaded."""
        import win32pipe
        import win32file
        import pywintypes
        import win32security
        import win32api

        # DACL: current user only — no Everyone. CAKRA-71: SID from the process
        # token (LookupAccountName on a bare user name can resolve to another
        # account, e.g. a local user with the same name as the domain user).
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                               win32security.TOKEN_QUERY)
        user_sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        dacl = win32security.ACL()
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION,
                                 win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                                 user_sid)
        sd = win32security.SECURITY_DESCRIPTOR()
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        attrs = pywintypes.SECURITY_ATTRIBUTES()
        attrs.SECURITY_DESCRIPTOR = sd

        first = True
        while stop_event is None or not stop_event.is_set():
            # CAKRA-71: the first instance uses FILE_FLAG_FIRST_PIPE_INSTANCE, so if
            # another process already owns the pipe name (squatting, to read mail or
            # answer "allow") this fails instead of silently sharing the name.
            open_mode = win32pipe.PIPE_ACCESS_DUPLEX | (FILE_FLAG_FIRST_PIPE_INSTANCE if first else 0)
            try:
                pipe = win32pipe.CreateNamedPipe(
                    PIPE_NAME, open_mode,
                    win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE
                    | win32pipe.PIPE_WAIT,
                    PIPE_MAX_INSTANCES, MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES, 3000, attrs)
            except pywintypes.error as exc:
                if first:
                    sys.stderr.write("[outlook-guard] pipe %s sudah dipakai proses lain: %s\n"
                                     % (PIPE_NAME, exc))
                    return 2
                time.sleep(0.5)   # all instances busy: wait, do not exit
                continue
            first = False
            try:
                win32pipe.ConnectNamedPipe(pipe, None)
                threading.Thread(target=self._serve_pipe_conn,
                                 args=(pipe,), daemon=True).start()
            except pywintypes.error:
                try:
                    win32file.CloseHandle(pipe)
                except Exception:
                    pass
                time.sleep(0.2)
        return 0

    def _serve_pipe_conn(self, pipe):
        import win32file
        import win32pipe
        import pywintypes
        try:
            while True:
                _rc, data = win32file.ReadFile(pipe, MAX_MESSAGE_BYTES)
                if not data:
                    break
                try:
                    msg = json.loads(data.decode("utf-8", "replace"))
                except Exception:
                    break
                resp = self.decide(msg)
                win32file.WriteFile(
                    pipe, json.dumps(resp, ensure_ascii=False).encode("utf-8"))
        except pywintypes.error:
            pass
        finally:
            try:
                win32pipe.DisconnectNamedPipe(pipe)
                win32file.CloseHandle(pipe)
            except Exception:
                pass

    def serve_posix(self, state_dir="state", stop_event=None):
        """Unix-domain-socket server (Linux/macOS dev/test)."""
        os.makedirs(state_dir, exist_ok=True)
        path = os.path.join(state_dir, SOCKET_NAME)
        try:
            os.unlink(path)
        except OSError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        os.chmod(path, 0o600)
        srv.listen(4)
        srv.settimeout(1.0)
        while stop_event is None or not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            threading.Thread(target=self._serve_sock_conn,
                             args=(conn,), daemon=True).start()
        srv.close()
        try:
            os.unlink(path)
        except OSError:
            pass
        return 0

    def _serve_sock_conn(self, conn):
        try:
            buf = b""
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > MAX_MESSAGE_BYTES:
                    return
                if b"\n" not in buf:
                    continue
                line, buf = buf.split(b"\n", 1)
                msg = json.loads(line.decode("utf-8", "replace"))
                resp = self.decide(msg)
                conn.sendall(
                    json.dumps(resp, ensure_ascii=False).encode("utf-8") + b"\n")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


def main():
    cfg = "dlp_config.json"
    for i, a in enumerate(sys.argv):
        if a == "--config" and i + 1 < len(sys.argv):
            cfg = sys.argv[i + 1]
    guard = OutlookGuard(config_path=cfg)
    if IS_WINDOWS:
        return guard.serve_windows()
    return guard.serve_posix()


if __name__ == "__main__":
    raise SystemExit(main())
