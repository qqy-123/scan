from __future__ import annotations

import asyncio

from app import traffic


class _FakePage:
    def __init__(self, sizes):
        self.sizes = list(sizes)
        self.waits = []

    async def screenshot(self, path):
        size = self.sizes.pop(0)
        if isinstance(size, Exception):
            raise size
        with open(path, "wb") as handle:
            handle.write(b"x" * size)

    async def wait_for_timeout(self, ms):
        self.waits.append(ms)


def test_save_screenshot_retries_small_images(tmp_path):
    path = tmp_path / "shot.png"
    page = _FakePage([1000, 12000])

    assert asyncio.run(traffic._save_screenshot(page, path))
    assert path.stat().st_size == 12000
    assert page.waits == [3000]


def test_save_screenshot_failure_removes_partial_file(tmp_path):
    path = tmp_path / "shot.png"
    path.write_bytes(b"partial")
    page = _FakePage([OSError("screenshot failed")])

    assert not asyncio.run(traffic._save_screenshot(page, path))
    assert not path.exists()


def test_browser_proxy_normalizes_socks5h():
    assert (
        traffic.browser_proxy_url("socks5h://127.0.0.1:1080")
        == "socks5://127.0.0.1:1080"
    )
    assert traffic.browser_proxy_url("socks5://127.0.0.1:1080") == (
        "socks5://127.0.0.1:1080"
    )
    assert traffic.browser_proxy_url("http://127.0.0.1:8080") == (
        "http://127.0.0.1:8080"
    )
    assert traffic.browser_proxy_url("") is None


def test_page_favicon_fallback_ignores_non_http_page_urls():
    assert traffic._page_favicon_url("https://example.com/path") == (
        "https://example.com/favicon.ico"
    )
    assert traffic._page_favicon_url("about:blank") is None
    assert traffic._page_favicon_url("data:text/html,<html></html>") is None
