from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import struct
from urllib.parse import unquote, urlsplit

import httpcore
import httpx

from .dns import PublicResolver, get_public_resolver

SOCKS4_REPLY_REASONS = {
    91: "request rejected or failed",
    92: "identd unreachable",
    93: "identd mismatch",
}


def _socks4_request(
    *,
    host: str,
    port: int,
    ip: str | None,
    userid: bytes,
    remote_dns: bool,
) -> bytes:
    if ip is not None:
        ip_bytes = socket.inet_aton(ip)
        suffix = userid + b"\x00"
    elif remote_dns:
        ip_bytes = b"\x00\x00\x00\x01"
        suffix = userid + b"\x00" + host.encode("idna") + b"\x00"
    else:
        raise ValueError("SOCKS4 local DNS request requires a resolved IPv4")
    return struct.pack("!BBH", 4, 1, port) + ip_bytes + suffix


async def _read_exact(stream, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = await stream.read(max_bytes=size - len(data))
        if not chunk:
            raise httpcore.ProxyError(
                "SOCKS4 proxy closed connection during handshake"
            )
        data.extend(chunk)
    return bytes(data)


async def init_socks4_connection(
    stream,
    *,
    host: str,
    port: int,
    remote_dns: bool,
    resolver: PublicResolver,
    userid: bytes = b"",
    timeout: float | None = None,
) -> None:
    ip: str | None = None
    if not remote_dns:
        ip = await resolver.resolve(host)
    else:
        try:
            parsed = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        else:
            if parsed.version == 4 and parsed.is_global:
                ip = str(parsed)
    request = _socks4_request(
        host=host,
        port=port,
        ip=ip,
        userid=userid,
        remote_dns=remote_dns,
    )
    await stream.write(request)

    async def read_reply() -> bytes:
        return await _read_exact(stream, 8)

    coro = read_reply()
    reply = (
        await asyncio.wait_for(coro, timeout=timeout)
        if timeout
        else await coro
    )
    version, code = reply[0], reply[1]
    if version not in {0, 4}:
        raise httpcore.ProxyError(
            f"SOCKS4 malformed reply: invalid version {version}"
        )
    if code != 90:
        reason = SOCKS4_REPLY_REASONS.get(code, f"reply code {code}")
        raise httpcore.ProxyError(
            f"Proxy Server could not connect: SOCKS4 {reason}."
        )


class AsyncSocks4Connection(httpcore.AsyncConnectionInterface):
    def __init__(
        self,
        *,
        proxy_origin: httpcore.Origin,
        remote_origin: httpcore.Origin,
        remote_dns: bool,
        resolver: PublicResolver,
        userid: bytes = b"",
        ssl_context: ssl.SSLContext | None = None,
        keepalive_expiry: float | None = None,
        http1: bool = True,
        http2: bool = False,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self._proxy_origin = proxy_origin
        self._remote_origin = remote_origin
        self._remote_dns = remote_dns
        self._resolver = resolver
        self._userid = userid
        self._ssl_context = ssl_context
        self._keepalive_expiry = keepalive_expiry
        self._http1 = http1
        self._http2 = http2
        self._network_backend = network_backend or httpcore.AnyIOBackend()
        self._connect_lock = asyncio.Lock()
        self._connection: httpcore.AsyncConnectionInterface | None = None
        self._connect_failed = False

    async def handle_async_request(
        self, request: httpcore.Request
    ) -> httpcore.Response:
        timeouts = request.extensions.get("timeout", {})
        sni_hostname = request.extensions.get("sni_hostname", None)
        timeout = timeouts.get("connect", None)

        async with self._connect_lock:
            if self._connection is None:
                try:
                    stream = await self._network_backend.connect_tcp(
                        host=self._proxy_origin.host.decode("ascii"),
                        port=self._proxy_origin.port,
                        timeout=timeout,
                    )
                    try:
                        await init_socks4_connection(
                            stream,
                            host=self._remote_origin.host.decode("ascii"),
                            port=self._remote_origin.port,
                            remote_dns=self._remote_dns,
                            resolver=self._resolver,
                            userid=self._userid,
                            timeout=timeout,
                        )
                    except BaseException:
                        await stream.aclose()
                        raise

                    if self._remote_origin.scheme == b"https":
                        ssl_context = (
                            self._ssl_context or httpcore.default_ssl_context()
                        )
                        alpn = (
                            ["http/1.1", "h2"]
                            if self._http2
                            else ["http/1.1"]
                        )
                        ssl_context.set_alpn_protocols(alpn)
                        stream = await stream.start_tls(
                            ssl_context=ssl_context,
                            server_hostname=(
                                sni_hostname
                                or self._remote_origin.host.decode("ascii")
                            ),
                            timeout=timeout,
                        )

                    ssl_object = stream.get_extra_info("ssl_object")
                    http2_negotiated = (
                        ssl_object is not None
                        and ssl_object.selected_alpn_protocol() == "h2"
                    )
                    if http2_negotiated or (self._http2 and not self._http1):
                        self._connection = httpcore.AsyncHTTP2Connection(
                            origin=self._remote_origin,
                            stream=stream,
                            keepalive_expiry=self._keepalive_expiry,
                        )
                    else:
                        self._connection = httpcore.AsyncHTTP11Connection(
                            origin=self._remote_origin,
                            stream=stream,
                            keepalive_expiry=self._keepalive_expiry,
                        )
                except Exception:
                    self._connect_failed = True
                    raise
            elif not self._connection.is_available():
                raise httpcore.ConnectionNotAvailable()

        return await self._connection.handle_async_request(request)

    def can_handle_request(self, origin: httpcore.Origin) -> bool:
        return origin == self._remote_origin

    async def aclose(self) -> None:
        if self._connection is not None:
            await self._connection.aclose()

    def is_available(self) -> bool:
        return self._connection is not None and self._connection.is_available()

    def has_expired(self) -> bool:
        return self._connection is not None and self._connection.has_expired()

    def is_idle(self) -> bool:
        return self._connection is not None and self._connection.is_idle()

    def is_closed(self) -> bool:
        return self._connection is None or self._connection.is_closed()

    def info(self) -> str:
        if self._connection is not None:
            return self._connection.info()
        return "SOCKS4 connection"


class AsyncSOCKS4Proxy(httpcore.AsyncConnectionPool):
    def __init__(
        self,
        proxy_url: str,
        *,
        remote_dns: bool,
        resolver: PublicResolver | None = None,
        ssl_context: ssl.SSLContext | None = None,
        max_connections: int | None = 10,
        max_keepalive_connections: int | None = None,
        keepalive_expiry: float | None = None,
        http1: bool = True,
        http2: bool = False,
        retries: int = 0,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        super().__init__(
            ssl_context=ssl_context,
            max_connections=max_connections,
            max_keepalive_connections=max_keepalive_connections,
            keepalive_expiry=keepalive_expiry,
            http1=http1,
            http2=http2,
            retries=retries,
            network_backend=network_backend,
        )
        parsed = urlsplit(proxy_url)
        if not parsed.hostname or not parsed.port:
            raise ValueError(f"invalid SOCKS4 proxy URL: {proxy_url}")
        host = parsed.hostname.encode("ascii")
        self._proxy_origin = httpcore.Origin(
            scheme=b"socks4",
            host=host,
            port=parsed.port,
        )
        self._remote_dns = remote_dns
        self._resolver = resolver or get_public_resolver()
        self._userid = (
            unquote(parsed.username).encode("utf-8")
            if parsed.username
            else b""
        )

    def create_connection(
        self, origin: httpcore.Origin
    ) -> httpcore.AsyncConnectionInterface:
        return AsyncSocks4Connection(
            proxy_origin=self._proxy_origin,
            remote_origin=origin,
            remote_dns=self._remote_dns,
            resolver=self._resolver,
            userid=self._userid,
            ssl_context=self._ssl_context,
            keepalive_expiry=self._keepalive_expiry,
            http1=self._http1,
            http2=self._http2,
            network_backend=self._network_backend,
        )


class AsyncSOCKS4Transport(httpx.AsyncHTTPTransport):
    def __init__(
        self,
        proxy: str,
        *,
        remote_dns: bool,
        verify: bool = False,
        limits: httpx.Limits | None = None,
        resolver: PublicResolver | None = None,
    ) -> None:
        limits = limits or httpx.Limits(
            max_connections=200,
            max_keepalive_connections=50,
        )
        super().__init__(
            verify=verify,
            trust_env=False,
            limits=limits,
            retries=0,
        )
        ssl_context = ssl.create_default_context()
        if not verify:
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
        self._pool = AsyncSOCKS4Proxy(
            proxy,
            remote_dns=remote_dns,
            resolver=resolver,
            ssl_context=ssl_context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=True,
            http2=False,
            retries=0,
        )
