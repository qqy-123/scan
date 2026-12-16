from __future__ import annotations

import asyncio
import ssl

import httpx
import pytest

from app.net import policy
from app.net.clients import GuardedTransport, make_control_client, make_target_client
from app.net.policy import TargetNotAllowed, validate_target_url


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://10.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "file:///etc/passwd",
        "http://user:password@example.com/",
    ],
)
async def test_non_public_targets_are_rejected(url):
    with pytest.raises(TargetNotAllowed):
        await validate_target_url(url)


@pytest.mark.asyncio
async def test_public_address_can_be_allowed(monkeypatch):
    monkeypatch.setattr(
        "app.net.policy._unsafe_address",
        lambda address: False,
    )
    await validate_target_url("https://93.184.216.34/")


@pytest.mark.asyncio
async def test_private_targets_require_explicit_opt_in(monkeypatch):
    monkeypatch.setenv("SCAN_ALLOW_PRIVATE_NETWORKS", "true")
    await validate_target_url("http://127.0.0.1:8080/")


@pytest.mark.asyncio
async def test_proxy_mode_allows_unresolved_and_polluted_domains(monkeypatch):
    async def resolve_fails(host, port):
        raise TargetNotAllowed("target hostname could not be resolved")

    monkeypatch.setattr(policy, "_resolve_host", resolve_fails)
    await validate_target_url("https://only-resolves-at-proxy.example/", via_proxy=True)

    async def resolve_private(host, port):
        return {"127.0.0.2"}

    monkeypatch.setattr(policy, "_resolve_host", resolve_private)
    with pytest.raises(TargetNotAllowed):
        await validate_target_url("https://polluted.example/")
    await validate_target_url("https://polluted.example/", via_proxy=True)


@pytest.mark.asyncio
async def test_proxy_mode_still_blocks_local_targets():
    for url in (
        "http://127.0.0.1/",
        "http://10.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost/",
        "http://service.internal/",
    ):
        with pytest.raises(TargetNotAllowed):
            await validate_target_url(url, via_proxy=True)


@pytest.mark.asyncio
async def test_target_and_control_clients_are_separate():
    scan = make_target_client(proxy=None, connect_timeout=1, read_timeout=1)
    control = make_control_client()
    try:
        assert isinstance(scan._transport, GuardedTransport)
        assert scan._transport._inner._pool._ssl_context.verify_mode == ssl.CERT_NONE
        assert control._transport._pool._ssl_context.verify_mode == ssl.CERT_REQUIRED
        assert scan.follow_redirects is False
        assert control.follow_redirects is False
    finally:
        await scan.aclose()
        await control.aclose()


@pytest.mark.asyncio
async def test_proxied_target_client_relaxes_only_local_dns_checks(monkeypatch):
    calls = []

    async def fake_validate(url, **kwargs):
        calls.append((url, kwargs))

    class OKTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            return httpx.Response(200, request=request)

    monkeypatch.setattr("app.net.clients.validate_target_url", fake_validate)
    proxied = make_target_client(
        proxy="http://127.0.0.1:7897", connect_timeout=1, read_timeout=1
    )
    try:
        assert proxied._transport._via_proxy is True
    finally:
        await proxied.aclose()

    transport = GuardedTransport(OKTransport())
    transport._via_proxy = True
    try:
        response = await transport.handle_async_request(
            httpx.Request("GET", "https://polluted.example/")
        )
        assert response.status_code == 200
        assert calls[-1][1] == {"via_proxy": True}
    finally:
        await transport.aclose()


@pytest.mark.asyncio
async def test_target_transport_bounds_stalled_proxy_handshake(monkeypatch):
    class SlowTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            await asyncio.sleep(1)
            raise AssertionError("should have timed out")

    async def allow(_url):
        return None

    monkeypatch.setattr("app.net.clients.validate_target_url", allow)
    transport = GuardedTransport(SlowTransport(), timeout=0.05)
    try:
        with pytest.raises(httpx.ReadTimeout):
            await transport.handle_async_request(
                httpx.Request("GET", "https://example.com/")
            )
    finally:
        await transport.aclose()
