from __future__ import annotations

import socket
import struct

import httpcore
import pytest

from app.net.dns import PublicResolver, TargetDnsError
from app.net.socks4 import init_socks4_connection


class FakeStream:
    def __init__(self, reply: bytes):
        self.reply = reply
        self.written = b""
        self.pos = 0
        self.closed = False

    async def write(self, data: bytes) -> None:
        self.written += data

    async def read(self, max_bytes: int = 4096) -> bytes:
        chunk = self.reply[self.pos:self.pos + max_bytes]
        self.pos += len(chunk)
        return chunk

    async def aclose(self) -> None:
        self.closed = True


class FakeResolver:
    def __init__(self, ip: str | None = "38.57.234.38"):
        self.ip = ip
        self.hosts: list[str] = []

    async def resolve(self, host: str) -> str:
        self.hosts.append(host)
        if not self.ip:
            raise TargetDnsError(f"unresolved {host}")
        return self.ip


@pytest.mark.asyncio
async def test_socks4_resolves_host_locally_and_sends_ipv4():
    stream = FakeStream(b"\x00\x5a\x00\x00\x00\x00\x00\x00")
    resolver = FakeResolver()

    await init_socks4_connection(
        stream,
        host="hyjc52.top",
        port=2549,
        remote_dns=False,
        resolver=resolver,
    )

    assert resolver.hosts == ["hyjc52.top"]
    expected = (
        struct.pack("!BBH", 4, 1, 2549)
        + socket.inet_aton("38.57.234.38")
        + b"\x00"
    )
    assert stream.written == expected


@pytest.mark.asyncio
async def test_socks4a_sends_hostname_to_proxy():
    stream = FakeStream(b"\x00\x5a\x00\x00\x00\x00\x00\x00")
    resolver = FakeResolver()

    await init_socks4_connection(
        stream,
        host="hyjc52.top",
        port=443,
        remote_dns=True,
        resolver=resolver,
    )

    assert resolver.hosts == []
    expected = (
        struct.pack("!BBH", 4, 1, 443)
        + b"\x00\x00\x00\x01"
        + b"\x00"
        + b"hyjc52.top\x00"
    )
    assert stream.written == expected


@pytest.mark.asyncio
async def test_socks4_rejection_is_target_side_error():
    stream = FakeStream(b"\x00\x5b\x00\x00\x00\x00\x00\x00")

    with pytest.raises(httpcore.ProxyError, match="Proxy Server could not connect"):
        await init_socks4_connection(
            stream,
            host="example.com",
            port=80,
            remote_dns=True,
            resolver=FakeResolver(),
        )


@pytest.mark.asyncio
async def test_socks4_closed_connection_is_proxy_error():
    stream = FakeStream(b"")

    with pytest.raises(httpcore.ProxyError, match="closed connection"):
        await init_socks4_connection(
            stream,
            host="example.com",
            port=80,
            remote_dns=True,
            resolver=FakeResolver(),
        )


class FakeResponse:
    status_code = 200

    def __init__(self, answers):
        self._answers = answers

    def json(self):
        return {"Status": 0, "Answer": self._answers}


class FakeDoHClient:
    def __init__(self, answers):
        self.answers = answers
        self.calls = 0

    async def get(self, url, **kwargs):
        self.calls += 1
        return FakeResponse(self.answers)


@pytest.mark.asyncio
async def test_public_resolver_uses_doh_answer_and_caches(monkeypatch):
    resolver = PublicResolver()
    client = FakeDoHClient(
        [{"type": 1, "TTL": 120, "data": "38.57.234.38"}]
    )
    resolver._client = client

    assert await resolver.resolve("hyjc52.top") == "38.57.234.38"
    assert await resolver.resolve("hyjc52.top") == "38.57.234.38"
    assert client.calls == 1


@pytest.mark.asyncio
async def test_public_resolver_rejects_private_dns_answers():
    resolver = PublicResolver(timeout=0.05)
    resolver._client = FakeDoHClient(
        [{"type": 1, "TTL": 60, "data": "127.0.0.2"}]
    )

    with pytest.raises(TargetDnsError):
        await resolver.resolve("nonexistent.invalid")


@pytest.mark.asyncio
async def test_public_resolver_falls_back_to_udp_when_doh_empty(monkeypatch):
    resolver = PublicResolver(timeout=0.05)
    resolver._client = FakeDoHClient([])

    async def fake_udp(server, host, **kwargs):
        assert host == "mxbxkzskfhwiehrhjxk1ndz.exc929.com"
        return ["125.39.155.86"] if server == "119.29.29.29" else []

    monkeypatch.setattr("app.net.dns._query_udp_a", fake_udp)

    assert (
        await resolver.resolve("mxbxkzskfhwiehrhjxk1ndz.exc929.com")
        == "125.39.155.86"
    )
