"""Allowlisting HTTPS CONNECT proxy: the only way out of the fetcher (SEC-006).

The fetcher has no route to the internet. It reaches the proxy over an internal network, and the
proxy tunnels TCP only to the allowlisted hosts on port 443. The tunnel is opaque (TLS stays
end to end), so the proxy sees host and port but never paths or credentials.

Rules, all enforced before any upstream connection is made:
- only the CONNECT method, only port 443, only exact host names from the allowlist;
- the name is resolved here, every address must be public (no loopback, private, link-local such as
  the cloud metadata endpoint, or reserved ranges), and the connection goes to the resolved
  address, never to the name again, so a DNS answer cannot be swapped between check and use;
- request header size, time to connect, idle time, total tunnel time and the number of
  simultaneous tunnels are all bounded.
"""

import asyncio
import ipaddress
import logging
import socket
from collections.abc import Awaitable, Callable, Iterable

log = logging.getLogger("egress")

ALLOWED_PORT = 443
MAX_HEADER_BYTES = 8192
HEADER_TIMEOUT_SECONDS = 10
CONNECT_TIMEOUT_SECONDS = 10
IDLE_TIMEOUT_SECONDS = 120
MAX_TUNNEL_SECONDS = 300
MAX_CONNECTIONS = 8

Resolver = Callable[[str, int], Awaitable[list[str]]]
Connector = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


def is_public_ip(value: str) -> bool:
    """True only for globally routable addresses."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped  # ::ffff:10.0.0.1 must be judged as 10.0.0.1
    return addr.is_global and not addr.is_multicast


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def _printable(raw: bytes) -> str:
    return raw[:100].decode("ascii", errors="backslashreplace")


class EgressProxy:
    def __init__(
        self,
        allowed_hosts: Iterable[str],
        *,
        max_connections: int = MAX_CONNECTIONS,
        resolver: Resolver = system_resolver,
        connector: Connector = asyncio.open_connection,
    ) -> None:
        self.allowed_hosts = frozenset(h.strip().lower() for h in allowed_hosts if h.strip())
        self.max_connections = max_connections
        self._resolve = resolver
        self._connect = connector
        self._active = 0

    async def serve(self, host: str, port: int) -> asyncio.Server:
        return await asyncio.start_server(self.handle, host, port, limit=MAX_HEADER_BYTES)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._active >= self.max_connections:
            await self._reply(writer, 503, "Busy")
            return
        self._active += 1
        try:
            await self._handle(reader, writer)
        except Exception:  # noqa: BLE001 - one bad connection must not stop the proxy
            log.exception("connection crashed")
        finally:
            self._active -= 1
            await self._close(writer)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT_SECONDS)
        except (asyncio.LimitOverrunError, ValueError):
            await self._reply(writer, 431, "Request Header Fields Too Large")
            return
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            return
        request_line = head.split(b"\r\n", 1)[0]
        parts = request_line.split(b" ")
        if len(parts) != 3 or not parts[2].startswith(b"HTTP/1."):
            await self._reply(writer, 400, "Bad Request")
            return
        method, target = parts[0], parts[1]
        if method != b"CONNECT":
            await self._reply(writer, 405, "Method Not Allowed")
            return
        host, port = self._parse_target(target)
        if host is None or port != ALLOWED_PORT or host not in self.allowed_hosts:
            log.warning("denied %s", _printable(target))
            await self._reply(writer, 403, "Forbidden")
            return
        try:
            addresses = await asyncio.wait_for(self._resolve(host, port), CONNECT_TIMEOUT_SECONDS)
        except (TimeoutError, OSError):
            await self._reply(writer, 502, "Bad Gateway")
            return
        if not addresses or not all(is_public_ip(a) for a in addresses):
            # One non-public answer is enough to refuse: never mix addresses we cannot trust.
            log.warning("denied %s: resolves to a non-public address %s", host, addresses)
            await self._reply(writer, 403, "Forbidden")
            return
        upstream = await self._open_upstream(addresses, port)
        if upstream is None:
            await self._reply(writer, 502, "Bad Gateway")
            return
        up_reader, up_writer = upstream
        log.info("tunnel to %s", host)
        try:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await asyncio.wait_for(
                asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer)),
                MAX_TUNNEL_SECONDS,
            )
        except (TimeoutError, ConnectionError, OSError):
            pass
        finally:
            await self._close(up_writer)

    @staticmethod
    def _parse_target(target: bytes) -> tuple[str | None, int | None]:
        try:
            text = target.decode("ascii")
        except UnicodeDecodeError:
            return None, None
        host, sep, port = text.rpartition(":")
        if not sep or not port.isdigit() or not port.isascii() or not host:
            return None, None
        return host.lower(), int(port)

    async def _open_upstream(
        self, addresses: list[str], port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        for address in addresses:
            try:
                return await asyncio.wait_for(self._connect(address, port), CONNECT_TIMEOUT_SECONDS)
            except (TimeoutError, OSError):
                continue
        return None

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, code: int, reason: str) -> None:
        try:
            head = f"HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            writer.write(head.encode())
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    @staticmethod
    async def _close(writer: asyncio.StreamWriter) -> None:
        try:
            writer.close()
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass


async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    """Copy until EOF or idle timeout, then half-close so the other direction can finish."""
    try:
        while True:
            data = await asyncio.wait_for(src.read(65536), IDLE_TIMEOUT_SECONDS)
            if not data:
                break
            dst.write(data)
            await dst.drain()
        if dst.can_write_eof():
            dst.write_eof()
    except (TimeoutError, ConnectionError, OSError):
        dst.close()
