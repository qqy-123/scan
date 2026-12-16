from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx
from socksio.exceptions import SOCKSError

from .dns import TargetDnsError
from .policy import TargetNotAllowed

logger = logging.getLogger(__name__)

SUPPORTED_PROXY_SCHEMES = frozenset(
    {"http", "https", "socks4", "socks4a", "socks5", "socks5h"}
)
REMOTE_DNS_SCHEMES = frozenset(
    {"http", "https", "socks4a", "socks5", "socks5h"}
)
TRANSPORT_ERRORS = (httpx.HTTPError, SOCKSError)
DEFAULT_CHECK_URL = (
    os.environ.get("SCAN_PROXY_CHECK_URL", "").strip()
    or "https://cp.cloudflare.com/generate_204"
)
FALLBACK_CHECK_URL = "http://ip.3322.net"
WARMUP_CONCURRENCY = max(
    1, min(64, int(os.environ.get("SCAN_PROXY_WARMUP_CONCURRENCY", "16")))
)
WARMUP_TIMEOUT = max(
    1.0, float(os.environ.get("SCAN_PROXY_WARMUP_TIMEOUT", "6"))
)
SLOT_CONCURRENCY = max(
    1, min(64, int(os.environ.get("SCAN_PROXY_SLOT_CONCURRENCY", "4")))
)
MAX_WARMUP_LATENCY = max(
    1.0, float(os.environ.get("SCAN_PROXY_MAX_LATENCY", "5"))
)
WAIT_TIMEOUT = max(
    1.0, float(os.environ.get("SCAN_PROXY_WAIT_TIMEOUT", "60"))
)
MAX_PROXY_ATTEMPTS = max(
    1, min(10, int(os.environ.get("SCAN_PROXY_MAX_ATTEMPTS", "3")))
)
COOLDOWN_BASE = max(
    1.0, float(os.environ.get("SCAN_PROXY_COOLDOWN_BASE", "15"))
)
COOLDOWN_MAX = max(
    COOLDOWN_BASE, float(os.environ.get("SCAN_PROXY_COOLDOWN_MAX", "300"))
)
MAX_BODY_BYTES = max(
    65536, int(os.environ.get("SCAN_PROXY_MAX_BODY_BYTES", "500000"))
)
REQUEST_TIMEOUT = max(
    5.0, float(os.environ.get("SCAN_PROXY_REQUEST_TIMEOUT", "30"))
)


def parse_proxy_list(
    value: str | list[str] | tuple[str, ...] | None,
) -> list[str]:
    if value is None:
        return []
    raw_items = (
        value if isinstance(value, (list, tuple))
        else re.split(r"[\r\n,]+", str(value))
    )
    proxies: list[str] = []
    seen: set[str] = set()
    for raw in raw_items:
        item = str(raw).strip()
        if not item or item.startswith("#"):
            continue
        parsed = urlsplit(item)
        scheme = parsed.scheme.lower()
        if scheme not in SUPPORTED_PROXY_SCHEMES:
            raise ValueError(
                f"不支持的代理协议：{scheme or '未指定'}"
                "（支持 http/https/socks4/socks4a/socks5/socks5h）"
            )
        if not parsed.hostname:
            raise ValueError(f"代理地址缺少主机名：{item}")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"代理端口无效：{item}") from exc
        if port is None:
            raise ValueError(f"代理地址缺少端口：{item}")
        if item not in seen:
            seen.add(item)
            proxies.append(item)
    return proxies


def first_proxy(value: str | list[str] | tuple[str, ...] | None) -> str | None:
    try:
        proxies = parse_proxy_list(value)
    except ValueError:
        return None
    return proxies[0] if proxies else None


def _proxy_label(url: str) -> str:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{host}{port}"


def _target_side_proxy_error(exc: Exception) -> bool:
    return isinstance(exc, TargetDnsError) or (
        isinstance(exc, httpx.ProxyError)
        and "proxy server could not connect" in str(exc).lower()
    )


def _supports_remote_dns(url: str) -> bool:
    return urlsplit(url).scheme.lower() in REMOTE_DNS_SCHEMES


async def _bounded_response(
    response: httpx.Response, max_bytes: int
) -> httpx.Response:
    chunks: list[bytes] = []
    total = 0
    async for chunk in response.aiter_bytes():
        if total < max_bytes:
            piece = chunk[:max_bytes - total]
            chunks.append(piece)
            total += len(piece)
        if total >= max_bytes:
            break
    body = b"".join(chunks)
    headers = httpx.Headers(
        (key, value)
        for key, value in response.headers.multi_items()
        if key.lower() not in {"content-encoding", "content-length"}
    )
    headers["content-length"] = str(len(body))
    return httpx.Response(
        response.status_code,
        headers=headers,
        content=body,
        extensions=dict(response.extensions),
        request=response.request,
    )


@dataclass
class _ProxySlot:
    url: str
    client: httpx.AsyncClient
    semaphore: asyncio.Semaphore
    healthy: bool = True
    failures: int = 0
    cooldown_until: float = 0.0
    last_error: str = ""


class RotatingProxyClient:
    """HTTP client that rotates across direct proxy endpoints.

    Nodes are health-checked once, then used round-robin. Transport failures
    cool a node down and immediately move the request to the next candidate.
    """

    is_rotating_pool = True

    def __init__(
        self,
        proxies: list[str],
        client_factory,
        *,
        max_attempts: int | None = None,
        warmup_urls: tuple[str, ...] | list[str] | None = None,
        warmup_timeout: float | None = None,
        warmup_concurrency: int | None = None,
        slot_concurrency: int | None = None,
        max_warmup_latency: float | None = None,
        wait_timeout: float | None = None,
        cooldown_base: float | None = None,
        cooldown_max: float | None = None,
        clock=None,
    ):
        urls = list(dict.fromkeys(proxies))
        if not urls:
            raise ValueError("proxy pool must contain at least one proxy")
        slot_limit = max(
            1,
            slot_concurrency
            if slot_concurrency is not None else SLOT_CONCURRENCY,
        )
        self._slots = [
            _ProxySlot(
                url=url,
                client=client_factory(url),
                semaphore=asyncio.Semaphore(slot_limit),
            )
            for url in urls
        ]
        self._max_attempts = max(
            1,
            min(
                len(self._slots),
                max_attempts if max_attempts is not None else MAX_PROXY_ATTEMPTS,
            ),
        )
        if warmup_urls is None:
            self._warmup_urls = tuple(
                dict.fromkeys((DEFAULT_CHECK_URL, FALLBACK_CHECK_URL))
            )
        else:
            self._warmup_urls = tuple(dict.fromkeys(warmup_urls))
        self._warmup_timeout = (
            warmup_timeout if warmup_timeout is not None else WARMUP_TIMEOUT
        )
        self._warmup_concurrency = max(
            1,
            warmup_concurrency
            if warmup_concurrency is not None else WARMUP_CONCURRENCY,
        )
        self._max_warmup_latency = (
            max_warmup_latency
            if max_warmup_latency is not None else MAX_WARMUP_LATENCY
        )
        self._wait_timeout = (
            wait_timeout if wait_timeout is not None else WAIT_TIMEOUT
        )
        self._cooldown_base = (
            cooldown_base if cooldown_base is not None else COOLDOWN_BASE
        )
        self._cooldown_max = (
            cooldown_max if cooldown_max is not None else COOLDOWN_MAX
        )
        self._clock = clock or time.monotonic
        self._index = 0
        self._lock = asyncio.Lock()
        self._warmup_lock = asyncio.Lock()
        self._warmed = not self._warmup_urls

    async def _probe_warmup_url(self, slot: _ProxySlot, url: str) -> bool:
        async with slot.semaphore:
            try:
                response = await slot.client.get(
                    url, timeout=self._warmup_timeout
                )
            except (TargetNotAllowed, *TRANSPORT_ERRORS):
                return False
        return response.status_code < 500 and response.status_code != 407

    async def _check_slot(
        self, slot: _ProxySlot, sem: asyncio.Semaphore
    ) -> float | None:
        async with sem:
            for url in self._warmup_urls:
                started = time.monotonic()
                passed = True
                for _ in range(2):
                    results = await asyncio.gather(
                        self._probe_warmup_url(slot, url),
                        self._probe_warmup_url(slot, url),
                    )
                    if not all(results):
                        passed = False
                        break
                if passed:
                    return max(0.0, time.monotonic() - started)
        return None

    async def warmup(self) -> None:
        if self._warmed:
            return
        sem = asyncio.Semaphore(self._warmup_concurrency)
        results = await asyncio.gather(
            *(self._check_slot(slot, sem) for slot in self._slots)
        )
        now = self._clock()
        passed = [
            (slot, latency)
            for slot, latency in zip(self._slots, results)
            if latency is not None
        ]
        available = 0
        if passed:
            passed.sort(key=lambda item: item[1])
            selected = [
                (slot, latency)
                for slot, latency in passed
                if latency <= self._max_warmup_latency
            ]
            minimum = min(2, len(passed))
            if len(selected) < minimum:
                selected = passed[:minimum]
            available = len(selected)
            selected_urls = {slot.url for slot, _ in selected}
            for slot in self._slots:
                if slot.url in selected_urls:
                    slot.healthy = True
                    slot.failures = 0
                    slot.cooldown_until = 0.0
                    slot.last_error = ""
                else:
                    slot.healthy = False
                    slot.failures = max(1, slot.failures + 1)
                    slot.cooldown_until = max(
                        slot.cooldown_until,
                        now + min(self._cooldown_max, self._cooldown_base * 4),
                    )
                    slot.last_error = (
                        "warmup too slow"
                        if any(s.url == slot.url for s, _ in passed)
                        else "warmup failed"
                    )
        else:
            for slot in self._slots:
                slot.healthy = True
                slot.failures = 0
                slot.cooldown_until = 0.0
        labels = [
            _proxy_label(slot.url)
            for slot in self._slots
            if slot.healthy
        ]
        logger.info(
            "proxy pool warmup: %d/%d available %s",
            available,
            len(self._slots),
            labels,
        )
        self._warmed = True

    async def _ensure_warm(self) -> None:
        if self._warmed:
            return
        async with self._warmup_lock:
            if not self._warmed:
                await self.warmup()

    async def _candidate_order(
        self, exclude: set[str] | None = None
    ) -> list[int]:
        async with self._lock:
            total = len(self._slots)
            now = self._clock()
            start = self._index % total
            self._index = (start + 1) % total
            skipped = exclude or set()
            ordered = [(start + offset) % total for offset in range(total)]
            eligible = [
                index for index in ordered
                if self._slots[index].url not in skipped
            ]
            if not eligible:
                return []
            preferred = [
                index for index in eligible
                if self._slots[index].healthy
                and self._slots[index].cooldown_until <= now
            ]
            cooling_healthy = sorted(
                (
                    index for index in eligible
                    if self._slots[index].healthy
                    and self._slots[index].cooldown_until > now
                ),
                key=lambda index: self._slots[index].cooldown_until,
            )
            fallback_ready = [
                index for index in eligible
                if not self._slots[index].healthy
                and self._slots[index].cooldown_until <= now
            ]
            fallback_cooling = sorted(
                (
                    index for index in eligible
                    if not self._slots[index].healthy
                    and self._slots[index].cooldown_until > now
                ),
                key=lambda index: self._slots[index].cooldown_until,
            )
            return (
                preferred
                + cooling_healthy
                + fallback_ready
                + fallback_cooling
            )

    async def _take_candidates(
        self,
        count: int,
        exclude: set[str] | None = None,
    ) -> list[int]:
        return (await self._candidate_order(exclude))[:count]

    def _mark_failure(self, slot: _ProxySlot, exc: Exception) -> None:
        slot.failures += 1
        exponent = min(slot.failures - 1, 6)
        delay = min(
            self._cooldown_max,
            self._cooldown_base * (2 ** exponent),
        )
        now = self._clock()
        slot.cooldown_until = now + delay
        slot.last_error = f"{type(exc).__name__}: {exc}"

    def _mark_success(self, slot: _ProxySlot) -> None:
        slot.healthy = True
        slot.failures = 0
        slot.cooldown_until = 0.0
        slot.last_error = ""

    async def get(self, url: str, **kwargs) -> httpx.Response:
        await self._ensure_warm()
        order = await self._candidate_order()
        if not order:
            raise httpx.ProxyError("代理池中没有可用节点")
        tried: set[int] = set()
        attempts = 0
        local_dns_failed = False
        last_exc: Exception | None = None
        wait_deadline = time.monotonic() + self._wait_timeout
        while attempts < self._max_attempts:
            untried = [index for index in order if index not in tried]
            if local_dns_failed:
                untried = [
                    index for index in untried
                    if _supports_remote_dns(self._slots[index].url)
                ]
            if not untried:
                break
            healthy_untried = [
                index for index in untried if self._slots[index].healthy
            ]
            group = healthy_untried or untried
            index = next(
                (
                    candidate for candidate in group
                    if not self._slots[candidate].semaphore.locked()
                ),
                None,
            )
            if index is None:
                if time.monotonic() >= wait_deadline:
                    break
                await asyncio.sleep(0.02)
                continue
            tried.add(index)
            attempts += 1
            slot = self._slots[index]
            try:
                async with slot.semaphore:
                    response = await self._request_once(slot, url, **kwargs)
            except TargetNotAllowed:
                raise
            except (httpx.HTTPError, SOCKSError) as exc:
                last_exc = exc
                if isinstance(exc, TargetDnsError):
                    local_dns_failed = True
                    attempts -= 1
                elif _target_side_proxy_error(exc):
                    slot.last_error = f"{type(exc).__name__}: {exc}"
                else:
                    self._mark_failure(slot, exc)
                continue
            if response.status_code == 407:
                last_exc = httpx.ProxyError(
                    "407 Proxy Authentication Required",
                    request=response.request,
                )
                self._mark_failure(slot, last_exc)
                continue
            self._mark_success(slot)
            response.extensions["scan_proxy"] = slot.url
            return response
        if last_exc is None:
            raise httpx.ProxyError("代理池中没有可用节点")
        if isinstance(last_exc, httpx.HTTPError):
            raise last_exc
        raise httpx.ProxyError(f"代理池尝试均失败：{last_exc}") from last_exc

    async def _request_once(
        self, slot: _ProxySlot, url: str, **kwargs
    ) -> httpx.Response:
        request = httpx.Request("GET", url)

        async def read() -> httpx.Response:
            if hasattr(slot.client, "stream"):
                async with slot.client.stream("GET", url, **kwargs) as response:
                    return await _bounded_response(response, MAX_BODY_BYTES)
            return await slot.client.get(url, **kwargs)

        try:
            return await asyncio.wait_for(read(), timeout=REQUEST_TIMEOUT)
        except asyncio.TimeoutError as exc:
            raise httpx.ReadTimeout(
                f"proxy request exceeded {REQUEST_TIMEOUT:g}s total timeout",
                request=request,
            ) from exc

    async def pick_proxy(self, exclude: set[str] | None = None) -> str | None:
        await self._ensure_warm()
        order = await self._candidate_order(exclude)
        if not order:
            return None
        healthy = [index for index in order if self._slots[index].healthy]
        for group in (healthy, order):
            for index in group:
                if not self._slots[index].semaphore.locked():
                    return self._slots[index].url
        return self._slots[(healthy or order)[0]].url

    async def aclose(self) -> None:
        await asyncio.gather(
            *(slot.client.aclose() for slot in self._slots),
            return_exceptions=True,
        )
