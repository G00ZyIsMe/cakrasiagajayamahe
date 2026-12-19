"""Request body limits for the upload and playbook routes.

FastAPI reads a whole body (multipart goes to a temp file on disk) before the
handler and its auth checks run, so a limit inside the handler comes too late.
"""
from __future__ import annotations

import asyncio

from fastapi import HTTPException
from starlette.responses import JSONResponse

_MB = 1024 * 1024


class BodyLimitMiddleware:
    """`limits`: (path prefix, max bytes); the first match counts."""

    def __init__(self, app, limits):
        self.app, self.limits = app, tuple(limits)

    async def __call__(self, scope, receive, send):
        limit = 0
        if scope["type"] == "http":
            limit = next((n for prefix, n in self.limits if scope["path"].startswith(prefix)), 0)
        if not limit:
            return await self.app(scope, receive, send)
        too_big = JSONResponse({"detail": "ukuran kiriman maksimal %d MB" % (limit // _MB)}, 413)
        size = dict(scope["headers"]).get(b"content-length", b"")
        if size.isdigit() and int(size) > limit:
            return await too_big(scope, receive, send)
        seen, started = 0, False

        async def counted():  # chunked bodies have no content-length
            nonlocal seen
            message = await receive()
            seen += len(message.get("body") or b"")
            if seen > limit:
                raise HTTPException(413)
            return message

        async def answer(message):
            nonlocal started
            if seen > limit and not started:
                return  # FastAPI turns the exception above into a 400
            started = True
            await send(message)

        await self.app(scope, counted, answer)
        if seen > limit and not started:
            await too_big(scope, receive, send)


class UploadAuthMiddleware:
    """CAKRA-84 (N8): log in and role BEFORE an upload body is read.

    FastAPI parses File(...) (and spools anything over 1 MB to a temp file) before
    the route's Depends(...) run, so without this a caller without any token could
    make the server read and store up to ~100 MB per request before the 401.
    `guards`: (method, path, roles, exact) — the first match decides. Every other
    multipart POST/PUT under /api/ needs a valid session too (roles None).
    The route keeps its own checks; this only refuses earlier."""

    def __init__(self, app, guards, identify):
        self.app, self.guards, self.identify = app, tuple(guards), identify

    def _rule(self, scope):
        method, path = scope.get("method", ""), scope["path"]
        for m, p, roles, exact in self.guards:
            if method == m and (path == p if exact else path.startswith(p)):
                return roles
        if method in ("POST", "PUT", "PATCH") and path.startswith("/api/"):
            ctype = dict(scope["headers"]).get(b"content-type", b"").lower()
            if ctype.startswith(b"multipart/"):
                return ()
        return None

    async def __call__(self, scope, receive, send):
        roles = self._rule(scope) if scope["type"] == "http" else None
        if roles is None:
            return await self.app(scope, receive, send)
        authz = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        try:
            who = await asyncio.to_thread(self.identify, authz)
        except HTTPException as e:
            return await JSONResponse({"detail": e.detail}, e.status_code)(scope, receive, send)
        if roles and (who or {}).get("role") not in roles:
            return await JSONResponse({"detail": "Akses ditolak: role tidak berwenang"}, 403)(
                scope, receive, send)
        return await self.app(scope, receive, send)
