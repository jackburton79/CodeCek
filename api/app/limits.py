"""Request body size limit, enforced before any form parsing (SEC-004).

FastAPI reads and parses a whole form before it checks per-field limits, and Starlette allows
up to 1000 fields of 1 MB each: far more than the API container's memory. Every form in this
app is a few hundred bytes, so anything larger is refused up front, with or without a
Content-Length header.
"""

import re

from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_BODY_BYTES = 16 * 1024


class BodyTooLargeError(Exception):
    pass


class BodySizeLimitMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        max_bytes: int = MAX_BODY_BYTES,
        exceptions: tuple[tuple[re.Pattern[str], str, int], ...] = (),
    ) -> None:
        """`exceptions`: (path pattern, method, limit) for the few routes that take files."""
        self.app = app
        self.max_bytes = max_bytes
        self.exceptions = exceptions

    def _limit(self, scope: Scope) -> int:
        for pattern, method, limit in self.exceptions:
            if scope.get("method") == method and pattern.fullmatch(scope.get("path", "")):
                return limit
        return self.max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self._limit(scope)

        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None:
            try:
                too_big = int(declared) > limit
            except ValueError:
                too_big = True
            if too_big:
                await self._reject(send)
                return

        received = 0
        response_started = False

        async def counting_receive() -> Message:
            # Bodies sent without Content-Length (chunked) are counted as they arrive.
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise BodyTooLargeError
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, counting_receive, tracking_send)
        except BodyTooLargeError:
            if response_started:
                raise
            await self._reject(send)

    @staticmethod
    async def _reject(send: Send) -> None:
        body = b"Payload Too Large"
        headers = [
            (b"content-type", b"text/plain; charset=utf-8"),
            (b"content-length", str(len(body)).encode()),
            (b"connection", b"close"),
        ]
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": body})
