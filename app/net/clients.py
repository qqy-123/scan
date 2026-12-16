"""Separate HTTP trust domains for target scans and credential-bearing calls."""

from __future__ import annotations

import asyncio
import os
from urllib.parse import urlsplit

import httpx

from .policy import validate_target_url
from .socks4 import AsyncSOCKS4Transport

SCAN_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)


class GuardedTransport(httpx.AsyncBaseTransport):
    """Validate every request, including direct calls and browser-independent probes."""

    def __init__(self, inner: httpx.AsyncBaseTransport, *, timeout: float | None = None):
        self._inner = inner
        self._timeout = timeout
        self._via_proxy = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._via_proxy:
            await validate_target_url(str(request.url), via_proxy=True)
        else:
            await validate_target_url(str(request.url))
        if self._timeout is None:
            return await self._inner.handle_async_request(request)
        try:
            return await asyncio.wait_for(
                self._inner.handle_async_request(request),
                timeout=self._timeout,
            )
        except asyncio.TimeoutError as exc:
            raise httpx.ReadTimeout("total request timeout", request=request) from exc

    async def aclose(self) -> None:
        await self._inner.aclose()


def make_target_client(
    *,
    proxy: str | None,
    connect_timeout: float,
    read_timeout: float,
) -> httpx.AsyncClient:
    """Client for untrusted targets.

    Certificate verification stays disabled because asset inventories contain
    self-signed appliances. This client must never carry platform or vendor
    API credentials and never sends platform cookies.
    """
    limits = httpx.Limits(max_connections=200, max_keepalive_connections=50)
    scheme = urlsplit(proxy).scheme.lower() if proxy else ""
    if scheme in {"socks4", "socks4a"}:
        transport = AsyncSOCKS4Transport(
            proxy,
            remote_dns=scheme == "socks4a",
            verify=False,
            limits=limits,
        )
    else:
        transport = httpx.AsyncHTTPTransport(
            verify=False,
            proxy=proxy or None,
            retries=0,
            limits=limits,
        )
    guarded = GuardedTransport(
        transport,
        timeout=connect_timeout + read_timeout + 5,
    )
    guarded._via_proxy = bool(proxy)
    return httpx.AsyncClient(
        transport=guarded,
        follow_redirects=False,
        timeout=httpx.Timeout(
            connect=connect_timeout,
            read=read_timeout,
            write=8,
            pool=30,
        ),
        headers={
            "User-Agent": SCAN_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        },
        limits=limits,
    )


def make_control_client(
    *,
    timeout: float = 20,
    proxy: str | None = None,
) -> httpx.AsyncClient:
    """Client for vendor APIs. Never accepts a caller-controlled destination."""
    configured_proxy = os.environ.get("SCAN_CONTROL_PROXY", "").strip() or proxy
    return httpx.AsyncClient(
        verify=True,
        trust_env=False,
        proxy=configured_proxy or None,
        follow_redirects=False,
        timeout=httpx.Timeout(timeout),
        headers={"User-Agent": "scan-control/0.2"},
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
    )
