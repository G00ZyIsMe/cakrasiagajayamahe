"""Token redaction in uvicorn logs (W18)."""
from __future__ import annotations

import io
import json
import logging
import logging.config
import os

from server.log_filters import RedactTokenFilter, redact

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
LOG_CONFIG = os.path.join(ROOT, "deploy", "uvicorn-log.json")


def test_redact_query_variants() -> None:
    assert redact("GET /api/stream?token=abc.def-ghi HTTP/1.1") == "GET /api/stream?token=*** HTTP/1.1"
    assert redact("/x?a=1&access_token=AAA&b=2") == "/x?a=1&access_token=***&b=2"
    assert redact("/x?refresh_token=R1;foo") == "/x?refresh_token=***;foo"
    assert redact("/x?TOKEN=Up") == "/x?TOKEN=***"
    assert redact('"WebSocket /ws/dlp/remote/s1?token=eyJ.x.y" [accepted]') == '"WebSocket /ws/dlp/remote/s1?token=***" [accepted]'


def test_redact_leaves_other_params() -> None:
    assert redact("/x?mytoken=keep&id_token_hint=1") == "/x?mytoken=keep&id_token_hint=1"
    assert redact("/api/health") == "/api/health"
    assert redact("") == ""


def _record(msg, args):
    return logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, msg, args, None)


def test_filter_rewrites_access_args() -> None:
    rec = _record('%s - "%s %s HTTP/%s" %d', ("1.2.3.4:5", "GET", "/api/stream?token=SECRET", "1.1", 200))
    assert RedactTokenFilter().filter(rec) is True
    out = rec.getMessage()
    assert "SECRET" not in out and "token=***" in out
    assert rec.args[4] == 200


def test_filter_never_drops_or_raises() -> None:
    rec = _record("plain %s", (object(),))
    assert RedactTokenFilter().filter(rec) is True
    rec = _record("token=abc", None)
    assert RedactTokenFilter().filter(rec) is True
    assert rec.getMessage() == "token=***"


def test_shipped_log_config_redacts_access_and_ws_lines() -> None:
    with open(LOG_CONFIG, encoding="utf-8") as fh:
        cfg = json.load(fh)
    logging.config.dictConfig(cfg)
    buf = io.StringIO()
    for name in ("uvicorn", "uvicorn.access"):
        for h in logging.getLogger(name).handlers:
            h.setStream(buf)
    logging.getLogger("uvicorn.access").info(
        '%s - "%s %s HTTP/%s" %d', "1.2.3.4:5", "GET", "/api/stream?token=LEAK1", "1.1", 200
    )
    logging.getLogger("uvicorn.error").info(
        '%s - "WebSocket %s" [accepted]', "1.2.3.4:5", "/ws/dlp/remote/s1?token=LEAK2"
    )
    out = buf.getvalue()
    assert "LEAK1" not in out and "LEAK2" not in out, out
    assert out.count("token=***") == 2, out


def main() -> int:
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
