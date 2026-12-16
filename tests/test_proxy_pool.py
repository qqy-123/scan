from __future__ import annotations

import httpx
import pytest

from app.net.proxy_pool import RotatingProxyClient, parse_proxy_list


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
        "socks5h://2.2.2.2:1080, http://1.1.1.1:8080\n"
        "# comment\n"
    )
    assert parse_proxy_list(value) == [
        "http://1.1.1.1:8080",
        "socks5h://2.2.2.2:1080",
    ]
    with pytest.raises(ValueError, match="不支持的代理协议"):
        parse_proxy_list("socks4://1.1.1.1:1080")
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
        "http://a:8080": [httpx.ConnectError("down"), httpx.ConnectError("down")],
        "http://b:8080": [_response("http://check/", status=204), _response()],
    }, warmup_urls=("http://check/",), max_attempts=2)

    response = await pool.get("https://example.com")

    assert response.extensions["scan_proxy"] == "http://b:8080"
    assert len(children["http://a:8080"].calls) == 1
    assert len(children["http://b:8080"].calls) == 2
    await pool.aclose()


@pytest.mark.asyncio
async def test_warmup_dead_node_stays_out_after_cooldown_expires():
    now = 100.0
    pool, children = _pool({
        "http://a:8080": [httpx.ConnectError("down")],
        "http://b:8080": [_response("http://check/", status=204), _response()],
    }, warmup_urls=("http://check/",), max_attempts=1,
        clock=lambda: now, cooldown_base=10)

    response = await pool.get("https://example.com")
    assert response.extensions["scan_proxy"] == "http://b:8080"

    now += 1000.0
    for _ in range(4):
        response = await pool.get("https://example.com")
        assert response.extensions["scan_proxy"] == "http://b:8080"
    assert len(children["http://a:8080"].calls) == 1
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
