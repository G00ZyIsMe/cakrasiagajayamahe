"""Browser sessions: HttpOnly cookies set by the server, CSRF check, revocation
of long-lived connections (T3, T10, T11).

API clients keep using `Authorization: Bearer`. For browsers CookieAuthMiddleware
turns the session cookie into that header, so every route and dependency sees
one kind of credential. JavaScript never gets a token; it only sees the marker
cookie holding the expiry time.

Cookie names differ between HTTPS and plain HTTP (port 8080 is open on purpose):
cookies ignore the port, and a browser refuses to let an HTTP page replace a
Secure cookie, so shared names would break login on one of the two.
"""
from __future__ import annotations

import asyncio
import sqlite3
import time
from urllib.parse import parse_qsl, urlencode, urlsplit

from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse, Response

from . import auth

CSRF_HEADER = "x-cakra-csrf"  # sent by static/cakra-auth.js; needs a CORS preflight elsewhere
QUERY_TOKEN = "cakra.query_token"
_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# These bring their own credentials and do not act on the cookie session.
_CSRF_EXEMPT = ("/api/login", "/auth/login", "/auth/session")
_API_PREFIXES = ("/api/", "/auth/", "/admin/", "/my/", "/pam/")
WATCH_POLL_S = 2.0
WATCH_RECHECK_S = 30.0


# ── cookies ───────────────────────────────────────────────────────────────
def is_https(conn: HTTPConnection) -> bool:
    fwd = conn.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return (fwd or conn.scope.get("scheme", "")) in ("https", "wss")


def _names(https: bool) -> tuple[str, str, str]:
    """(access, refresh, marker)"""
    if https:
        return "__Host-garuda_token", "__Secure-garuda_refresh", "__Secure-garuda_exp"
    return "garuda_token", "garuda_refresh", "garuda_exp"


def cookie_token(conn: HTTPConnection) -> str:
    # the plain name is also what pages before CAKRA-13 set from JavaScript
    return conn.cookies.get(_names(True)[0]) or conn.cookies.get(_names(False)[0]) or ""


def cookie_refresh(conn: HTTPConnection) -> str:
    return conn.cookies.get(_names(is_https(conn))[1]) or ""


def set_cookies(conn: HTTPConnection, resp: Response, token: str, expires_at: float,
                refresh: str = "") -> None:
    https = is_https(conn)
    access, refresh_name, marker = _names(https)
    left = max(1, int(expires_at - time.time()))
    opts = {"secure": https, "samesite": "strict"}
    resp.set_cookie(access, token, max_age=left, path="/", httponly=True, **opts)
    if refresh:
        resp.set_cookie(refresh_name, refresh, max_age=auth.REFRESH_TTL, path="/auth",
                        httponly=True, **opts)
    else:
        resp.delete_cookie(refresh_name, path="/auth", httponly=True, **opts)
    resp.set_cookie(marker, str(int(expires_at)), path="/",
                    max_age=auth.REFRESH_TTL if refresh else left, **opts)


def clear_cookies(conn: HTTPConnection, resp: Response) -> None:
    https = is_https(conn)
    access, refresh_name, marker = _names(https)
    opts = {"secure": https, "samesite": "strict"}
    resp.delete_cookie(access, path="/", httponly=True, **opts)
    resp.delete_cookie(refresh_name, path="/auth", httponly=True, **opts)
    resp.delete_cookie(marker, path="/", **opts)
    if https:  # cookie set by JavaScript before CAKRA-13
        resp.delete_cookie(_names(False)[0], path="/")


def wants_cookies_only(conn: HTTPConnection) -> bool:
    """Our own pages: keep tokens out of the response body, so script running
    in the page cannot read them."""
    return bool(conn.headers.get(CSRF_HEADER))


# ── CSRF ──────────────────────────────────────────────────────────────────
def csrf_ok(conn: HTTPConnection) -> bool:
    """Sent by one of our own pages? Sec-Fetch-Site is set by the browser itself
    (HTTPS only); the custom header cannot be added by another origin."""
    site = conn.headers.get("sec-fetch-site", "")
    return site == "same-origin" if site else bool(conn.headers.get(CSRF_HEADER))


def _origin_ok(conn: HTTPConnection) -> bool:
    """WebSocket handshakes get no preflight, so compare Origin with Host.
    nginx `$host` drops the port; compare it only when it is there."""
    origin = urlsplit(conn.headers.get("origin", ""))
    host = urlsplit("//" + conn.headers.get("host", ""))
    try:
        return bool(origin.hostname) and origin.hostname == host.hostname and (
            host.port is None or (origin.port or {"https": 443}.get(origin.scheme, 80)) == host.port)
    except ValueError:  # malformed port
        return False


def ws_token(ws: HTTPConnection) -> str:
    """Session token of a dashboard WebSocket, from the cookie."""
    return cookie_token(ws) if _origin_ok(ws) else ""


# ── middleware ────────────────────────────────────────────────────────────
class CookieAuthMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        # T10: take ?token= out of the URL before anything logs or audits it.
        # Changed in place: uvicorn's access log reads this same dict.
        if b"token=" in scope.get("query_string", b""):
            pairs = parse_qsl(scope["query_string"].decode("latin-1"), keep_blank_values=True)
            kept = [(k, v) for k, v in pairs if k.lower() != "token"]
            if len(kept) != len(pairs):
                scope[QUERY_TOKEN] = next(v for k, v in pairs if k.lower() == "token")
                scope["query_string"] = urlencode(kept).encode("ascii")
        if scope["type"] == "http":
            conn = HTTPConnection(scope)
            # pages opened before CAKRA-13 send "Bearer " once their token is gone
            has_bearer = conn.headers.get("authorization", "").strip().lower() not in ("", "bearer")
            token = "" if has_bearer else cookie_token(conn)
            path = scope["path"]
            if token and path.startswith(_API_PREFIXES) and \
                    conn.headers.get("sec-fetch-site", "") in ("cross-site", "same-site"):
                token = ""
            if token and scope["method"] not in _SAFE_METHODS and path not in _CSRF_EXEMPT \
                    and not csrf_ok(conn):
                resp = JSONResponse({"detail": "Permintaan ditolak, muat ulang halaman"}, 403)
                return await resp(scope, receive, send)
            if token:
                scope["headers"] = [h for h in scope["headers"] if h[0] != b"authorization"]
                scope["headers"].append((b"authorization", b"Bearer " + token.encode("latin-1")))
        await self.app(scope, receive, send)


# ── long-lived connections ────────────────────────────────────────────────
async def wait_revoked(alive, kicked: asyncio.Event | None = None) -> None:
    """Return once alive() is False. alive() is blocking; it runs right away,
    after every revocation in this process, and every WATCH_RECHECK_S."""
    while not (kicked and kicked.is_set()):
        epoch, checked = auth.revocation_epoch(), time.monotonic()
        try:
            if not await asyncio.to_thread(alive):
                return
        except sqlite3.Error:  # busy database: no reason to drop a healthy connection
            await asyncio.sleep(WATCH_POLL_S)
            continue
        while epoch == auth.revocation_epoch() and time.monotonic() - checked < WATCH_RECHECK_S:
            if kicked is None:
                await asyncio.sleep(WATCH_POLL_S)
                continue
            try:
                await asyncio.wait_for(kicked.wait(), WATCH_POLL_S)
                return
            except asyncio.TimeoutError:
                pass
