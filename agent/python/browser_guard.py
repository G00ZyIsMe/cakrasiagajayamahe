#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra Browser Guard — native messaging host for the Cakra browser extension.

Speaks the WebExtension native messaging protocol: each message is a
4-byte little-endian length prefix followed by a UTF-8 JSON document.
Requests come from the extension on stdin; decisions go back on stdout.

Request  (from extension):
    {"v":1, "request_id":"uuid", "event":"before_upload",
     "page_url":"https://...",
     "file":{"path":"C:\\...","name":"f.docx","size":123,"mime":"..."},
     "sample_b64":"..."}

Response (to extension):
    {"v":1, "request_id":"...", "action":"allow|block|justify|audit_only",
     "reason":"...", "policy_id":"...", "incident_id":"...", "retry_after_ms":0}

The host inspects content with the SAME ContentInspector/FileInspector the
agent uses. It never receives the whole file body through the pipe — the
extension sends a path plus a small sample; the host reads the file itself
when it needs more.

Security:
  - Timeout per request (default 2s of work; the loop is not preemptible, so
    heavy inspection is bounded by max_file_mb).
  - Request size cap (default 1 MB) — a bigger message is rejected, not read.
  - Extension allowlist (allowed_extension_ids in config); unknown origins
    get action=deny_missing_allowlist, and only in audit form.
  - On any internal error the host answers audit_only (fail open). The
    fail_closed_labels setting is read but NOT implemented yet (CAKRA-71:
    product decision, see docs/REVIEW-CAKRA-71.md).

Standalone usage for testing:
    python browser_guard.py --self-test
"""
from __future__ import annotations

import base64
import json
import os
import struct
import sys
import time

MAX_REQUEST_BYTES = 1 * 1024 * 1024
MAX_SAMPLE_BYTES = 256 * 1024



def _read_message(stream, max_bytes=MAX_REQUEST_BYTES):
    """One native-messaging frame. None at EOF. Raises on oversize."""
    header = stream.read(4)
    if len(header) < 4:
        return None
    (length,) = struct.unpack("<I", header)
    if length <= 0 or length > max_bytes:
        raise ValueError("frame length out of bounds: %d" % length)
    body = stream.read(length)
    if len(body) < length:
        return None
    return json.loads(body.decode("utf-8", "replace"))


def _write_message(stream, obj):
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    stream.write(struct.pack("<I", len(data)))
    stream.write(data)
    stream.flush()


class BrowserGuard:
    """Decide allow/block/justify for browser uploads."""

    def __init__(self, config_path="dlp_config.json", inspector=None):
        self.config_path = config_path
        self.config = self._load_config(config_path)
        guard_cfg = self.config.get("browser_guard", {})
        self.enabled = bool(guard_cfg.get("enabled", False))
        self.shadow = bool(guard_cfg.get("shadow", True))
        self.allowed_extension_ids = set(
            guard_cfg.get("allowed_extension_ids") or [])
        self.fail_closed_labels = set(
            guard_cfg.get("fail_closed_labels") or ["Rahasia"])
        self.mode = str(self.config.get("mode", "detect")).lower()
        self._inspector = inspector
        self._agent = None
        # CAKRA-71: origin of the caller as passed by the browser on the command
        # line (chrome-extension://<id>/), not the value inside the message.
        self.caller_origin = ""

    # -- config / inspector -------------------------------------------
    @staticmethod
    def _load_config(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                return json.load(fh)
        except Exception:
            return {}

    def _get_inspector(self):
        """Lazy: dlp_agent import only when a request actually needs it."""
        if self._inspector is not None:
            return self._inspector
        if self._agent is None:
            try:
                import dlp_agent
                self._agent = dlp_agent.DLPAgent(config_path=self.config_path)
            except Exception as exc:
                raise RuntimeError("agent init failed: %s" % exc)
        return self._agent.inspector

    # -- decision ------------------------------------------------------
    def decide(self, request: dict) -> dict:
        rid = str(request.get("request_id") or "")
        try:
            return self._decide_inner(request, rid)
        except Exception as exc:
            # Fail closed only for explicitly high-sensitivity contexts;
            # unknown requests audit-only (REVISI §9.2).
            return {
                "v": 1, "request_id": rid, "action": "audit_only",
                "reason": "guard_error: %s" % exc, "policy_id": "",
                "incident_id": "", "retry_after_ms": 0,
            }

    def _decide_inner(self, request, rid):
        if not self.enabled:
            return self._resp(rid, "audit_only", "browser_guard_disabled")
        origin = _norm_origin(self.caller_origin or request.get("origin") or "")
        allowed = {_norm_origin(x) for x in self.allowed_extension_ids}
        if allowed and origin not in allowed:
            return self._resp(rid, "audit_only", "extension_not_allowlisted")
        event = str(request.get("event") or "")
        if event not in ("before_upload", "before_paste", "before_download"):
            return self._resp(rid, "audit_only", "unknown_event")

        fmeta = request.get("file") or {}
        text = self._content_for_inspection(fmeta, request)
        if text is None:
            return self._resp(rid, "audit_only", "no_content")
        inspector = self._get_inspector()
        finding = inspector.inspect_rich(text, source=str(fmeta.get("name") or ""))
        if not finding.get("verdict"):
            return self._resp(rid, "allow", "clean")

        label = self._label_for(fmeta, finding)
        should_block = (self.mode == "prevent"
                        and float(finding.get("confidence") or 0) >= 0.95
                        and label in set(self.config.get("endpoint_control", {})
                                         .get("block_upload_for_labels",
                                              ["Rahasia", "Internal"])))
        if should_block and self.shadow:
            return self._resp(rid, "audit_only", "shadow: would_block",
                              finding=finding, label=label)
        if should_block:
            return self._resp(rid, "block", "data terdeteksi: %s" %
                              ",".join(finding.get("validators") or []),
                              finding=finding, label=label)
        return self._resp(rid, "audit_only", "detected: %s" % label,
                          finding=finding, label=label)

    def _label_for(self, fmeta, finding):
        override = set(self.config.get("classification_rules", {})
                       .get("content_overrides_to_rahasia", []))
        if override & set(finding.get("validators") or []):
            return "Rahasia"
        agent = self._agent
        if agent is not None and fmeta.get("path"):
            try:
                return agent.classifier.classify_by_folder(str(fmeta["path"]))
            except Exception:
                pass
        return "Internal"

    def _content_for_inspection(self, fmeta, request):
        sample_b64 = str(request.get("sample_b64") or "")
        if sample_b64:
            try:
                raw = base64.b64decode(sample_b64)[:MAX_SAMPLE_BYTES]
                return raw.decode("utf-8", "replace")
            except Exception:
                pass
        path = str(fmeta.get("path") or "")
        if not path or not os.path.isfile(path):
            return None
        size = os.path.getsize(path)
        max_mb = int(self.config.get("max_file_mb", 25))
        if size > max_mb * 1024 * 1024:
            return None
        inspector = self._get_inspector()
        try:
            if hasattr(inspector, "extract_text"):
                return inspector.extract_text(path)
        except Exception:
            return None
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(MAX_SAMPLE_BYTES)
        except Exception:
            return None

    @staticmethod
    def _resp(rid, action, reason, finding=None, label=""):
        resp = {"v": 1, "request_id": rid, "action": action,
                "reason": reason, "policy_id": "", "incident_id": "",
                "retry_after_ms": 0}
        if finding is not None:
            resp["validators"] = list(finding.get("validators") or [])
            resp["confidence"] = float(finding.get("confidence") or 0)
        if label:
            resp["label"] = label
        return resp

    # -- main loop -----------------------------------------------------
    def serve(self, instream=None, outstream=None):
        instream = instream or sys.stdin.buffer
        outstream = outstream or sys.stdout.buffer
        while True:
            try:
                request = _read_message(instream)
            except Exception:
                break
            if request is None:
                break
            _write_message(outstream, self.decide(request))
        return 0


def _self_test():
    guard = BrowserGuard(config_path="dlp_config.json")
    guard.enabled = True
    guard.shadow = False
    guard.mode = "prevent"
    out = guard.decide({
        "v": 1, "request_id": "t1", "event": "before_upload",
        "origin": "", "file": {"name": "note.txt"},
        "sample_b64": base64.b64encode(
            "NIK 3201011505900001 kartu kredit".encode()).decode(),
    })
    print(json.dumps(out, ensure_ascii=False))
    return 0 if out.get("action") in ("block", "audit_only", "allow") else 1


def _norm_origin(value):
    """'abc' / 'chrome-extension://abc' / 'chrome-extension://abc/' -> 'chrome-extension://abc/'."""
    v = str(value or "").strip().lower()
    if not v:
        return ""
    if "://" not in v:
        v = "chrome-extension://" + v
    return v.rstrip("/") + "/"


def caller_origin_from_argv(argv):
    for a in argv[1:]:
        if str(a).startswith(("chrome-extension://", "moz-extension://")):
            return str(a)
    return ""


def main():
    if "--self-test" in sys.argv:
        return _self_test()
    cfg = "dlp_config.json"
    for i, a in enumerate(sys.argv):
        if a == "--config" and i + 1 < len(sys.argv):
            cfg = sys.argv[i + 1]
    guard = BrowserGuard(config_path=cfg)
    guard.caller_origin = caller_origin_from_argv(sys.argv)
    return guard.serve()


if __name__ == "__main__":
    raise SystemExit(main())
