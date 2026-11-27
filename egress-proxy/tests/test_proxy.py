import asyncio

import pytest

from egress_proxy import proxy as proxy_mod
from egress_proxy.proxy import EgressProxy, is_public_ip

PUBLIC = "93.184.216.34"


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.3.4",
        "192.168.1.1",
        "169.254.169.254",  # cloud metadata endpoint
        "100.64.0.1",  # carrier-grade NAT
        "0.0.0.0",  # noqa: S104
        "224.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:10.0.0.1",  # IPv4 private address wrapped in IPv6
        "::ffff:169.254.169.254",
        "not-an-address",
    ],
)
def test_non_public_addresses_are_refused(address):
    assert not is_public_ip(address)


@pytest.mark.parametrize("address", [PUBLIC, "140.82.121.4", "2606:4700:4700::1111"])
def test_public_addresses_are_accepted(address):
    assert is_public_ip(address)


class Harness:
    """Runs a proxy with fake DNS and a fake upstream (an echo server) and records what happened."""

    def __init__(self, answers, **kwargs):
        self.answers = answers
        self.connected_to = []
        self.resolved = []
        self.kwargs = kwargs
        self.clients = []

    async def __aenter__(self):
        async def echo(reader, writer):
            while data := await reader.read(1024):
                writer.write(data.upper())
                await writer.drain()
            writer.close()

        self.upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
        upstream_port = self.upstream.sockets[0].getsockname()[1]

        async def resolver(host, port):
            self.resolved.append(host)
            return self.answers

        async def connector(address, port):
            self.connected_to.append((address, port))
            return await asyncio.open_connection("127.0.0.1", upstream_port)

        self.proxy = EgressProxy(
            ["github.com", "gitlab.com"], resolver=resolver, connector=connector, **self.kwargs
        )
        self.server = await self.proxy.serve("127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        # Close every client first: an open tunnel would keep wait_closed() waiting forever, so a
        # wrongly accepted request would hang the test instead of failing it.
        for client in self.clients:
            client.close()
        self.server.close()
        self.upstream.close()
        await self.server.wait_closed()

    async def request(self, raw: bytes) -> tuple[bytes, asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        self.clients.append(writer)
        writer.write(raw)
        await writer.drain()
        status = await asyncio.wait_for(reader.readline(), 5)
        return status, reader, writer


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 30))


def connect(target: str) -> bytes:
    return f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()


def test_allowed_host_is_tunnelled_in_both_directions():
    async def scenario():
        async with Harness([PUBLIC]) as h:
            status, reader, writer = await h.request(connect("github.com:443"))
            assert b"200" in status
            await reader.readuntil(b"\r\n")  # blank line ending the response header
            writer.write(b"hello")
            await writer.drain()
            assert await asyncio.wait_for(reader.read(5), 5) == b"HELLO"
            writer.close()
            # The connection goes to the address that was checked, not to the name.
            assert h.connected_to == [(PUBLIC, 443)]

    run(scenario())


@pytest.mark.parametrize(
    "target",
    [
        "evil.example:443",
        "github.com:80",
        "github.com:22",
        "github.com:8443",
        "github.com.evil.example:443",
        "evil.example/github.com:443",
        "github.com@evil.example:443",
        "api.github.com:443",  # only the exact names in the allowlist
        "github.com.:443",
        "169.254.169.254:443",
        "127.0.0.1:443",
        "[::1]:443",
        "github.com",
        "github.com:",
        "github.com:44３",  # non-ASCII digit
        "gíthub.com:443",
    ],
)
def test_other_destinations_are_refused_without_connecting(target):
    async def scenario():
        async with Harness([PUBLIC]) as h:
            status, _, writer = await h.request(connect(target))
            assert b"403" in status
            assert h.connected_to == []
            writer.close()

    run(scenario())


@pytest.mark.parametrize(
    "answers",
    [["127.0.0.1"], ["169.254.169.254"], ["10.0.0.5"], [PUBLIC, "10.0.0.5"], ["::1"], []],
)
def test_allowed_name_resolving_to_a_private_address_is_refused(answers):
    """DNS rebinding / poisoned answer: the name is fine, the address is not."""

    async def scenario():
        async with Harness(answers) as h:
            status, _, writer = await h.request(connect("github.com:443"))
            assert b"403" in status
            assert h.connected_to == []
            writer.close()

    run(scenario())


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
def test_only_connect_is_supported(method):
    async def scenario():
        async with Harness([PUBLIC]) as h:
            raw = f"{method} http://github.com/ HTTP/1.1\r\nHost: github.com\r\n\r\n".encode()
            status, _, writer = await h.request(raw)
            assert b"405" in status
            assert h.resolved == []
            writer.close()

    run(scenario())


def test_malformed_request_line():
    async def scenario():
        async with Harness([PUBLIC]) as h:
            status, _, writer = await h.request(b"garbage\r\n\r\n")
            assert b"400" in status
            writer.close()

    run(scenario())


def test_oversized_header_is_refused():
    async def scenario():
        async with Harness([PUBLIC]) as h:
            raw = b"CONNECT github.com:443 HTTP/1.1\r\nX: " + b"a" * 20000 + b"\r\n\r\n"
            status, _, writer = await h.request(raw)
            assert b"431" in status
            assert h.connected_to == []
            writer.close()

    run(scenario())


def test_connection_limit():
    async def scenario():
        async with Harness([PUBLIC], max_connections=1) as h:
            status, reader, first = await h.request(connect("github.com:443"))
            assert b"200" in status
            status2, _, second = await h.request(connect("github.com:443"))
            assert b"503" in status2
            first.close()
            second.close()

    run(scenario())


def test_slot_is_released_when_the_client_leaves():
    async def scenario():
        async with Harness([PUBLIC], max_connections=1) as h:
            _, _, first = await h.request(connect("github.com:443"))
            first.close()
            await first.wait_closed()
            for _ in range(50):
                if h.proxy._active == 0:
                    break
                await asyncio.sleep(0.1)
            status, _, second = await h.request(connect("github.com:443"))
            assert b"200" in status
            second.close()

    run(scenario())


def test_unreachable_upstream_gives_bad_gateway(monkeypatch):
    async def scenario():
        async with Harness([PUBLIC]) as h:

            async def refuse(address, port):
                raise ConnectionRefusedError

            h.proxy._connect = refuse
            status, _, writer = await h.request(connect("github.com:443"))
            assert b"502" in status
            writer.close()

    run(scenario())


def test_silent_client_is_dropped(monkeypatch):
    monkeypatch.setattr(proxy_mod, "HEADER_TIMEOUT_SECONDS", 0.3)

    async def scenario():
        async with Harness([PUBLIC]) as h:
            reader, writer = await asyncio.open_connection("127.0.0.1", h.port)
            h.clients.append(writer)
            assert await asyncio.wait_for(reader.read(), 5) == b""  # closed by the proxy
            writer.close()

    run(scenario())
