from __future__ import annotations

import asyncio
import gzip

import httpx
import pytest

from app.net.dns import TargetDnsError
from app.net.proxy_pool import (
    MAX_BODY_BYTES,
    RotatingProxyClient,
    parse_proxy_list,
)


def _response(url: str = "https://example.com", status: int = 200) -> httpx.Response:
    return httpx.Response(
        status,
        request=httpx.Request("GET", url),
        text="ok",
    )


class _Child:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls: list[str] = []
        self.closed = False

    async def get(self, url: str, **kwargs):
        self.calls.append(url)
        outcome = self.outcomes.pop(0) if self.outcomes else _response(url)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    async def aclose(self):
        self.closed = True


def _pool(outcomes_by_url, **kwargs):
    children = {
        url: _Child(outcomes)
        for url, outcomes in outcomes_by_url.items()
    }
    client = RotatingProxyClient(
        list(outcomes_by_url),
        lambda url: children[url],
        warmup_urls=kwargs.pop("warmup_urls", ()),
        **kwargs,
    )
    return client, children


def test_parse_proxy_list_supports_multiline_comma_and_rejects_unknown_scheme():
    value = (
        "http://1.1.1.1:8080\n"
        "socks5h://2.2.2.2:1080, socks4://3.3.3.3:1080\n"
        "socks4a://4.4.4.4:1080\n"
        "# comment\n"
    )
    assert parse_proxy_list(value) == [
        "http://1.1.1.1:8080",
        "socks5h://2.2.2.2:1080",
        "socks4://3.3.3.3:1080",
        "socks4a://4.4.4.4:1080",
    ]
    with pytest.raises(ValueError, match="不支持的代理协议"):
        parse_proxy_list("socks6://1.1.1.1:1080")
    with pytest.raises(ValueError, match="缺少端口"):
        parse_proxy_list("http://1.1.1.1")


@pytest.mark.asyncio
async def test_rotates_to_next_proxy_after_transport_failure():
    pool, children = _pool({
        "http://a:8080": [httpx.ProxyError("dead")],
        "http://b:8080": [_response()],
    }, max_attempts=2)

    response = await pool.get("https://example.com")

    assert response.status_code == 200
    assert response.extensions["scan_proxy"] == "http://b:8080"
    assert len(children["http://a:8080"].calls) == 1
    assert len(children["http://b:8080"].calls) == 1
    await pool.aclose()


@pytest.mark.asyncio
async def test_socks4_dns_failure_moves_to_remote_dns_proxy():
    pool, children = _pool({
        "socks4://a:1080": [TargetDnsError("blocked locally")],
        "socks5h://b:15001": [_response()],
    }, max_attempts=1)

    response = await pool.get("https://blocked.example/")

    assert response.status_code == 200
    assert response.extensions["scan_proxy"] == "socks5h://b:15001"
    await pool.aclose()


@pytest.mark.asyncio
async def test_proxy_response_body_is_bounded():
    def handler(request):
        return httpx.Response(
            200,
            headers={"content-type": "application/octet-stream"},
            content=b"x" * (MAX_BODY_BYTES + 100_000),
            request=request,
        )

    child = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    pool = RotatingProxyClient(
        ["http://a:8080"],
        lambda _url: child,
        warmup_urls=(),
    )
    try:
        response = await pool.get("https://example.com/big.bin")
        assert response.status_code == 200
        assert len(response.content) == MAX_BODY_BYTES
    finally:
        await pool.aclose()


@pytest.mark.asyncio
async def test_proxy_response_gzip_body_is_decoded_once_and_bounded():
    compressed = gzip.compress(b"a" * (MAX_BODY_BYTES + 50_000))

    def handler(request):
        return httpx.Response(
            200,
            headers={
                "content-type": "text/html",
                "content-encoding": "gzip",
            },
            content=compressed,
            request=request,
        )

    child = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    pool = RotatingProxyClient(
        ["http://a:8080"],
        lambda _url: child,
        warmup_urls=(),
    )
    try:
        response = await pool.get("https://example.com/gzip")
        assert len(response.content) == MAX_BODY_BYTES
        assert response.text.startswith("aaaaaaaa")
        assert "content-encoding" not in response.headers
    finally:
        await pool.aclose()


@pytest.mark.asyncio
async def test_healthy_proxies_are_used_round_robin():
    pool, children = _pool({
        "http://a:8080": [],
        "http://b:8080": [],
        "http://c:8080": [],
    }, max_attempts=1)

    used = []
    for _ in range(4):
        response = await pool.get("https://example.com")
        used.append(response.extensions["scan_proxy"])

    assert used == [
        "http://a:8080",
        "http://b:8080",
        "http://c:8080",
        "http://a:8080",
    ]
    assert sum(len(child.calls) for child in children.values()) == 4
    await pool.aclose()


@pytest.mark.asyncio
async def test_failed_proxy_is_cooled_down_and_skipped():
    now = 100.0
    pool, _ = _pool({
        "http://a:8080": [httpx.ConnectTimeout("dead")],
        "http://b:8080": [],
        "http://c:8080": [],
    }, max_attempts=2, clock=lambda: now, cooldown_base=30)

    response = await pool.get("https://example.com")
    assert response.extensions["scan_proxy"] == "http://b:8080"
    assert await pool.pick_proxy(exclude={"http://b:8080"}) == "http://c:8080"
    assert await pool.pick_proxy() != "http://a:8080"
    await pool.aclose()


@pytest.mark.asyncio
async def test_warmup_excludes_unreachable_nodes():
    pool, children = _pool({
        "http://a:8080": [
            httpx.ConnectError("down"),
            httpx.ConnectError("down"),
        ],
        "http://b:8080": [
            _response("http://check/", status=204),
            _response("http://check/", status=204),
            _response("http://check/", status=204),
            _response("http://check/", status=204),
        ],
    }, warmup_urls=("http://check/",), max_attempts=2)

    response = await pool.get("https://example.com")

    assert response.extensions["scan_proxy"] == "http://b:8080"
    assert len(children["http://a:8080"].calls) == 2
    assert len(children["http://b:8080"].calls) == 5
    await pool.aclose()


@pytest.mark.asyncio
async def test_warmup_dead_node_stays_out_after_cooldown_expires():
    now = 100.0
    pool, children = _pool({
        "http://a:8080": [
            httpx.ConnectError("down"),
            httpx.ConnectError("down"),
        ],
        "http://b:8080": [
            _response("http://check/", status=204),
            _response("http://check/", status=204),
            _response("http://check/", status=204),
            _response("http://check/", status=204),
        ],
    }, warmup_urls=("http://check/",), max_attempts=1,
        clock=lambda: now, cooldown_base=10)

    response = await pool.get("https://example.com")
    assert response.extensions["scan_proxy"] == "http://b:8080"

    now += 1000.0
    for _ in range(4):
        response = await pool.get("https://example.com")
        assert response.extensions["scan_proxy"] == "http://b:8080"
    assert len(children["http://a:8080"].calls) == 2
    await pool.aclose()


@pytest.mark.asyncio
async def test_warmup_rejects_proxy_failing_concurrent_probes():
    pool, children = _pool({
        "http://a:8080": [
            _response("http://check/", status=204),
            httpx.ReadError("reset"),
        ],
        "http://b:8080": [
            _response("http://check/", status=204),
            _response("http://check/", status=204),
            _response("http://check/", status=204),
            _response("http://check/", status=204),
        ],
    }, warmup_urls=("http://check/",), max_attempts=1)

    response = await pool.get("https://example.com")

    assert response.extensions["scan_proxy"] == "http://b:8080"
    assert len(children["http://a:8080"].calls) == 2
    await pool.aclose()


@pytest.mark.asyncio
async def test_target_unreachable_reply_does_not_penalize_proxy():
    pool, _ = _pool({
        "http://a:8080": [
            httpx.ProxyError(
                "Proxy Server could not connect: Host unreachable."
            )
        ],
        "http://b:8080": [],
    }, max_attempts=2)

    response = await pool.get("https://example.com")

    assert response.extensions["scan_proxy"] == "http://b:8080"
    assert pool._slots[0].healthy is True
    assert pool._slots[0].failures == 0
    assert pool._slots[0].cooldown_until == 0.0
    await pool.aclose()


@pytest.mark.asyncio
async def test_saturated_healthy_slot_does_not_block_free_one():
    class SlowChild(_Child):
        async def get(self, url: str, **kwargs):
            self.calls.append(url)
            await asyncio.sleep(0.2)
            return _response(url)

    slow = SlowChild([])
    fast = _Child([])
    pool = RotatingProxyClient(
        ["http://a:8080", "http://b:8080"],
        lambda url: slow if url == "http://a:8080" else fast,
        warmup_urls=(),
        max_attempts=1,
        slot_concurrency=1,
    )
    try:
        first = asyncio.create_task(pool.get("https://example.com"))
        await asyncio.sleep(0.01)
        pool._index = 0
        second = await asyncio.wait_for(
            pool.get("https://example.com"), timeout=0.1
        )
        assert second.extensions["scan_proxy"] == "http://b:8080"
        await first
    finally:
        await pool.aclose()


@pytest.mark.asyncio
async def test_slot_concurrency_limits_inflight_requests():
    class SlowChild(_Child):
        def __init__(self):
            super().__init__([])
            self.active = 0
            self.max_active = 0

        async def get(self, url: str, **kwargs):
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            await asyncio.sleep(0.02)
            self.active -= 1
            return _response(url)

    child = SlowChild()
    pool = RotatingProxyClient(
        ["http://a:8080"],
        lambda url: child,
        warmup_urls=(),
        max_attempts=1,
        slot_concurrency=2,
    )
    try:
        await asyncio.gather(
            *(pool.get("https://example.com") for _ in range(6))
        )
        assert child.max_active == 2
    finally:
        await pool.aclose()


@pytest.mark.asyncio
async def test_transiently_failed_healthy_proxy_rejoins_after_cooldown():
    now = 100.0
    pool, children = _pool({
        "http://a:8080": [httpx.ConnectTimeout("slow")],
        "http://b:8080": [],
        "http://c:8080": [],
    }, max_attempts=3, clock=lambda: now, cooldown_base=10)

    response = await pool.get("https://example.com")
    assert response.extensions["scan_proxy"] == "http://b:8080"

    now += 11.0
    used = []
    for _ in range(3):
        response = await pool.get("https://example.com")
        used.append(response.extensions["scan_proxy"])
    assert "http://a:8080" in used
    assert len(children["http://a:8080"].calls) == 2
    await pool.aclose()
