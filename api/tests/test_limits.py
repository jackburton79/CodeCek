"""SEC-004: oversized request bodies are refused before any parsing."""

import asyncio

from app.limits import BodySizeLimitMiddleware

LIMIT = 100


async def _downstream(scope, receive, send):
    """Reads the whole body like a form parser would, then answers 200."""
    total = 0
    while True:
        message = await receive()
        total += len(message.get("body", b""))
        if not message.get("more_body", False):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": str(total).encode()})


def _call(headers, chunks, app=None):
    """Runs one request through the middleware and returns (status, body)."""
    sent = []
    pending = list(chunks)

    async def receive():
        body = pending.pop(0) if pending else b""
        return {"type": "http.request", "body": body, "more_body": bool(pending)}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/login", "headers": headers}
    middleware = BodySizeLimitMiddleware(app or _downstream, max_bytes=LIMIT)
    asyncio.run(middleware(scope, receive, send))
    status = sent[0]["status"]
    body = b"".join(m.get("body", b"") for m in sent[1:])
    return status, body


def test_small_body_passes():
    status, body = _call([(b"content-length", b"10")], [b"x" * 10])
    assert (status, body) == (200, b"10")


def test_declared_oversized_body_is_refused_without_reading_it():
    reads = []

    async def must_not_run(scope, receive, send):
        reads.append(1)

    status, _ = _call([(b"content-length", b"1000000")], [b"x" * 1000], app=must_not_run)
    assert status == 413
    assert reads == []


def test_invalid_content_length_is_refused():
    status, _ = _call([(b"content-length", b"abc")], [b"x"])
    assert status == 413


def test_chunked_oversized_body_is_cut_off():
    # No Content-Length: the limit is enforced while the body streams in.
    status, _ = _call([], [b"x" * 60, b"x" * 60, b"x" * 60])
    assert status == 413


def test_chunked_body_at_the_limit_passes():
    status, body = _call([], [b"x" * 50, b"x" * 50])
    assert (status, body) == (200, b"100")


def test_non_http_scopes_are_ignored():
    called = []

    async def app(scope, receive, send):
        called.append(scope["type"])

    middleware = BodySizeLimitMiddleware(app, max_bytes=LIMIT)
    asyncio.run(middleware({"type": "lifespan"}, None, None))
    assert called == ["lifespan"]
