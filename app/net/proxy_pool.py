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

from .policy import TargetNotAllowed

logger = logging.getLogger(__name__)

SUPPORTED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
TRANSPORT_ERRORS = (httpx.HTTPError, SOCKSError)
DEFAULT_CHECK_URL = (
    os.environ.get("SCAN_PROXY_CHECK_URL", "").strip() or "http://ip.3322.net"
)
FALLBACK_CHECK_URL = "https://cp.cloudflare.com/generate_204"
WARMUP_CONCURRENCY = max(
    1, min(64, int(os.environ.get("SCAN_PROXY_WARMUP_CONCURRENCY", "16")))
)
WARMUP_TIMEOUT = max(
    1.0, float(os.environ.get("SCAN_PROXY_WARMUP_TIMEOUT", "6"))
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
                "（支持 http/https/socks5/socks5h）"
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


@dataclass
class _ProxySlot:
    url: str
    client: httpx.AsyncClient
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
        cooldown_base: float | None = None,
        cooldown_max: float | None = None,
        clock=None,
    ):
        urls = list(dict.fromkeys(proxies))
        if not urls:
            raise ValueError("proxy pool must contain at least one proxy")
        self._slots = [
            _ProxySlot(url=url, client=client_factory(url))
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

    async def _check_slot(self, slot: _ProxySlot, sem: asyncio.Semaphore) -> bool:
        async with sem:
            for url in self._warmup_urls:
                try:
                    response = await slot.client.get(
                        url, timeout=self._warmup_timeout
                    )
                except (TargetNotAllowed, *TRANSPORT_ERRORS):
                    continue
                if response.status_code < 500 and response.status_code != 407:
                    return True
        return False

    async def warmup(self) -> None:
        if self._warmed:
            return
        sem = asyncio.Semaphore(self._warmup_concurrency)
        results = await asyncio.gather(
            *(self._check_slot(slot, sem) for slot in self._slots)
        )
        now = self._clock()
        available = sum(1 for ok in results if ok)
        if available:
            for slot, ok in zip(self._slots, results):
                slot.healthy = ok
                if ok:
                    slot.failures = 0
                    slot.cooldown_until = 0.0
                    slot.last_error = ""
                else:
                    slot.failures = max(1, slot.failures + 1)
                    slot.cooldown_until = max(
                        slot.cooldown_until,
                        now + min(self._cooldown_max, self._cooldown_base * 4),
                    )
                    slot.last_error = "warmup failed"
        else:
            for slot in self._slots:
                slot.healthy = True
                slot.cooldown_until = 0.0
        logger.info(
            "proxy pool warmup: %d/%d available",
            available,
            len(self._slots),
        )
        self._warmed = True

    async def _ensure_warm(self) -> None:
        if self._warmed:
            return
        async with self._warmup_lock:
            if not self._warmed:
                await self.warmup()

    async def _take_candidates(
        self,
        count: int,
        exclude: set[str] | None = None,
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
            )[:count]

    def _mark_failure(self, slot: _ProxySlot, exc: Exception) -> None:
        slot.failures += 1
        exponent = min(slot.failures - 1, 6)
        delay = min(
            self._cooldown_max,
            self._cooldown_base * (2 ** exponent),
        )
        slot.cooldown_until = self._clock() + delay
        slot.last_error = f"{type(exc).__name__}: {exc}"

    def _mark_success(self, slot: _ProxySlot) -> None:
        slot.healthy = True
        slot.failures = 0
        slot.cooldown_until = 0.0
        slot.last_error = ""

    async def get(self, url: str, **kwargs) -> httpx.Response:
        await self._ensure_warm()
        candidates = await self._take_candidates(self._max_attempts)
        last_exc: Exception | None = None
        for index in candidates:
            slot = self._slots[index]
            try:
                response = await slot.client.get(url, **kwargs)
            except TargetNotAllowed:
                raise
            except (httpx.HTTPError, SOCKSError) as exc:
                last_exc = exc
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

    async def pick_proxy(self, exclude: set[str] | None = None) -> str | None:
        await self._ensure_warm()
        selected = await self._take_candidates(1, exclude=exclude)
        return self._slots[selected[0]].url if selected else None

    async def aclose(self) -> None:
        await asyncio.gather(
            *(slot.client.aclose() for slot in self._slots),
            return_exceptions=True,
        )
