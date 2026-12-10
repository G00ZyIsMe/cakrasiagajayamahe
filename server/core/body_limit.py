"""Request body limits for the upload and playbook routes.

FastAPI reads a whole body (multipart goes to a temp file on disk) before the
handler and its auth checks run, so a limit inside the handler comes too late.
"""
from __future__ import annotations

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
