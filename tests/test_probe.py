from __future__ import annotations

import httpx
import pytest

from app import probe


def _response(url: str, status: int = 200, text: str = "<title>ok</title>") -> httpx.Response:
    request = httpx.Request("GET", url)
    return httpx.Response(
        status,
        request=request,
        headers={"content-type": "text/html"},
        text=text,
    )


@pytest.mark.asyncio
async def test_fetch_retries_connect_error_from_rotating_proxy(monkeypatch):
    calls = 0

    class FlakyClient:
        async def get(self, url):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise httpx.ProxyError("502 Bad Gateway")
            return _response(str(url))

    async def allow(_url):
        return None

    monkeypatch.setattr(probe, "validate_target_url", allow)

    result = await probe.fetch(FlakyClient(), "https://example.com")

    assert calls == 2
    assert result["alive"] is True
    assert result["title"] == "ok"


@pytest.mark.asyncio
async def test_fetch_does_not_retry_read_timeout(monkeypatch):
    calls = 0

    class SlowClient:
        async def get(self, url):
            nonlocal calls
            calls += 1
            raise httpx.ReadTimeout("target slow", request=httpx.Request("GET", url))

    async def allow(_url):
        return None

    monkeypatch.setattr(probe, "validate_target_url", allow)

    result = await probe.fetch(SlowClient(), "https://example.com")

    assert calls == 1
    assert result["alive"] is False
    assert result["error"].startswith("ReadTimeout:")
