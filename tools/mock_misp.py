#!/usr/bin/env python3
"""Mock MISP minimal untuk menguji connector push/pull tanpa Docker."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

ATTRS = [{"type": "ip-dst", "value": "198.51.100.66", "comment": "mock C2",
          "Tag": "amber"},
         {"type": "domain", "value": "mock-c2.example", "comment": "mock domain",
          "Tag": "amber"}]


class H(BaseHTTPRequestHandler):
    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if self.path.endswith("/attributes/add"):
            return self._send({"response": {"Attribute": {"id": "1"}}})
        if self.path.endswith("/attributes/restSearch"):
            return self._send({"response": {"Attribute": ATTRS}})
        return self._send({"error": "not found"}, 404)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(os.environ.get("MOCK_MISP_PORT", "18099"))), H).serve_forever()
