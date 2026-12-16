from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import struct
import time
import weakref

import httpx

from .policy import allow_private_networks

DOH_ENDPOINTS = (
    "https://dns.alidns.com/resolve",
    "https://doh.pub/dns-query",
)
UDP_DNS_SERVERS = (
    "119.29.29.29",
    "180.76.76.76",
    "114.114.114.114",
)
DEFAULT_TTL = 60
MIN_TTL = 15
MAX_TTL = 300
NEGATIVE_TTL = 15


class TargetDnsError(httpx.ConnectError):
    """Target hostname resolution failed; proxy nodes should not be penalized."""


def public_ipv4(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if ip.version != 4:
        return None
    if not allow_private_networks() and not ip.is_global:
        return None
    return str(ip)


def _skip_dns_name(data: bytes, pos: int) -> int:
    while pos < len(data):
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + length
    raise ValueError("truncated DNS name")


async def _query_udp_a(
    server: str, host: str, *, timeout: float = 3.0
) -> list[str]:
    loop = asyncio.get_running_loop()
    query_id = random.randrange(1, 65536)
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in host.split(".")
        if part
    )
    question = labels + b"\x00" + struct.pack("!HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        await loop.sock_sendto(sock, header + question, (server, 53))
        data, _ = await asyncio.wait_for(
            loop.sock_recvfrom(sock, 2048), timeout=timeout
        )
    finally:
        sock.close()
    if len(data) < 12 or struct.unpack("!H", data[:2])[0] != query_id:
        return []
    flags, qdcount, ancount = struct.unpack("!HHH", data[2:8])
    if flags & 0x000F:
        return []
    pos = 12
    for _ in range(qdcount):
        pos = _skip_dns_name(data, pos) + 4
    ips: list[str] = []
    for _ in range(ancount):
        pos = _skip_dns_name(data, pos)
        if pos + 10 > len(data):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack(
            "!HHIH", data[pos:pos + 10]
        )
        pos += 10
        if rtype == 1 and rclass == 1 and rdlen == 4 and pos + 4 <= len(data):
            ip = public_ipv4(socket.inet_ntoa(data[pos:pos + 4]))
            if ip:
                ips.append(ip)
        pos += rdlen
    return ips


class PublicResolver:
    """Resolve target A records through DoH to bypass polluted local DNS."""

    def __init__(self, *, timeout: float = 5.0):
        self._timeout = timeout
        self._cache: dict[str, tuple[str | None, float]] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._client: httpx.AsyncClient | None = None

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                verify=True,
                trust_env=False,
                timeout=httpx.Timeout(self._timeout),
                limits=httpx.Limits(
                    max_connections=16,
                    max_keepalive_connections=8,
                ),
            )
        return self._client

    async def resolve(self, host: str) -> str:
        name = host.strip().rstrip(".").lower()
        literal = public_ipv4(name)
        if literal:
            return literal
        try:
            ipaddress.ip_address(name)
        except ValueError:
            pass
        else:
            raise TargetDnsError(f"SOCKS4 无法直连非公网或 IPv6 地址：{name}")

        now = time.monotonic()
        cached = self._cache.get(name)
        if cached and cached[1] > now:
            if cached[0]:
                return cached[0]
            raise TargetDnsError(f"无法解析目标域名 {name}")
        lock = self._locks.setdefault(name, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            cached = self._cache.get(name)
            if cached and cached[1] > now:
                if cached[0]:
                    return cached[0]
                raise TargetDnsError(f"无法解析目标域名 {name}")
            ip, ttl = await self._resolve_uncached(name)
            self._cache[name] = (
                ip,
                time.monotonic() + (ttl if ip else NEGATIVE_TTL),
            )
            if not ip:
                raise TargetDnsError(f"无法解析目标域名 {name}")
            return ip

    async def _resolve_uncached(self, host: str) -> tuple[str | None, int]:
        for endpoint in DOH_ENDPOINTS:
            try:
                response = await self._http().get(
                    endpoint,
                    params={"name": host, "type": "A"},
                    headers={"accept": "application/dns-json"},
                )
                if response.status_code != 200:
                    continue
                payload = response.json()
                for answer in payload.get("Answer") or []:
                    if answer.get("type") != 1:
                        continue
                    ip = public_ipv4(str(answer.get("data") or ""))
                    if ip:
                        raw_ttl = int(answer.get("TTL") or DEFAULT_TTL)
                        ttl = max(MIN_TTL, min(MAX_TTL, raw_ttl))
                        return ip, ttl
            except (httpx.HTTPError, ValueError, TypeError):
                continue
        for server in UDP_DNS_SERVERS:
            try:
                ips = await _query_udp_a(
                    server, host, timeout=min(self._timeout, 3.0)
                )
            except (OSError, asyncio.TimeoutError, ValueError):
                continue
            if ips:
                return ips[0], DEFAULT_TTL
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host,
                None,
                family=socket.AF_INET,
                type=socket.SOCK_STREAM,
            )
        except OSError:
            infos = []
        for info in infos:
            ip = public_ipv4(str(info[4][0]))
            if ip:
                return ip, DEFAULT_TTL
        return None, NEGATIVE_TTL

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None


_RESOLVERS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


def get_public_resolver(timeout: float = 5.0) -> PublicResolver:
    loop = asyncio.get_running_loop()
    resolver = _RESOLVERS.get(loop)
    if resolver is None:
        resolver = PublicResolver(timeout=timeout)
        _RESOLVERS[loop] = resolver
    return resolver
