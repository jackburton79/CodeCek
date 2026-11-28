"""The broker's HTTP interface: POST /token {"owner", "repo"} -> {"token"}; GET /health.

It listens only on an internal network that the API shares with it. Anything the caller sends is
validated again here, because the caller (the API) is the component exposed to the internet.
"""

import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from broker_app.github import (
    OWNER,
    REPO,
    Config,
    HttpClient,
    mint,
)

log = logging.getLogger("broker")

MAX_BODY_BYTES = 512
REQUEST_TIMEOUT_SECONDS = 5
MAX_CONCURRENT = 8
# Tokens handed out per minute, for everybody together. The API already limits each user; this
# bounds what a compromised API could collect.
MAX_PER_MINUTE = 60


class RateLimit:
    """At most `limit` events in any `window` seconds."""

    def __init__(self, limit: int, window: float = 60.0, clock=time.monotonic) -> None:
        self._limit, self._window, self._clock = limit, window, clock
        self._events: list[float] = []
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = self._clock()
        with self._lock:
            self._events = [t for t in self._events if now - t < self._window]
            if len(self._events) >= self._limit:
                return False
            self._events.append(now)
            return True


class Broker:
    """What the handler needs: GitHub, the settings, the limits. None as config means disabled."""

    def __init__(
        self,
        http: HttpClient,
        config: Config | None,
        limiter: RateLimit | None = None,
    ) -> None:
        self.http = http
        self.config = config
        self.limiter = limiter or RateLimit(MAX_PER_MINUTE)
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT)

    def token_for(self, owner: str, repo: str) -> tuple[int, dict]:
        """(HTTP status, JSON body) for a validated request."""
        if self.config is None:
            return 503, {"error": "disabled"}
        if self.config.allowed_owners and owner.lower() not in self.config.allowed_owners:
            log.warning("refused: owner %s is not allowed", owner)
            return 403, {"error": "owner_not_allowed"}
        if not self.limiter.allow():
            log.warning("refused: too many tokens requested")
            return 429, {"error": "rate_limited"}
        try:
            token = mint(self.http, self.config, owner, repo)
        except Exception as exc:  # noqa: BLE001 - never leak details to the caller
            log.warning("could not create a token for %s/%s: %s", owner, repo, type(exc).__name__)
            return 502, {"error": "github"}
        if token is None:
            return 404, {"error": "not_installed"}
        log.info("token created for %s/%s", owner, repo)  # the repository, never the token
        return 200, {"token": token}


def make_handler(broker: Broker) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "broker"
        sys_version = ""
        timeout = REQUEST_TIMEOUT_SECONDS

        def log_message(self, format, *args):  # noqa: A002, ANN001, ANN002
            pass  # access lines would carry nothing useful; events are logged by the broker

        def _send(self, status: int, body: dict | None = None) -> None:
            payload = json.dumps(body if body is not None else {}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def send_error(self, code, message=None, explain=None):  # noqa: ANN001, ANN201
            # Unsupported methods and malformed requests: the same short JSON, no HTML page.
            self._send(int(code), {"error": "http"})

        def do_GET(self):  # noqa: N802
            if self.path == "/health":
                self._send(200, {"status": "ok", "enabled": broker.config is not None})
            else:
                self._send(404)

        def do_POST(self):  # noqa: N802
            if self.path != "/token":
                self._send(404)
                return
            parsed = self._read_request()
            if parsed is None:
                return
            if not broker.slots.acquire(blocking=False):
                self._send(503, {"error": "busy"})
                return
            try:
                status, body = broker.token_for(*parsed)
            finally:
                broker.slots.release()
            self._send(status, body)

        def _read_request(self) -> tuple[str, str] | None:
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                length = -1
            if ctype != "application/json" or length <= 0:
                self._send(400, {"error": "bad_request"})
                return None
            if length > MAX_BODY_BYTES:
                self._send(413, {"error": "too_large"})
                return None
            try:
                data = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeDecodeError, OSError):
                self._send(400, {"error": "bad_request"})
                return None
            owner = data.get("owner") if isinstance(data, dict) else None
            repo = data.get("repo") if isinstance(data, dict) else None
            valid = (
                isinstance(owner, str)
                and isinstance(repo, str)
                and OWNER.fullmatch(owner)
                and REPO.fullmatch(repo)
                and repo not in (".", "..")
            )
            if not valid:
                self._send(400, {"error": "bad_request"})
                return None
            return owner, repo

    return Handler


def make_server(broker: Broker, host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), make_handler(broker))
    server.daemon_threads = True
    return server
