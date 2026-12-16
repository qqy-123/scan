"""Network policy for requests sent to untrusted scan targets."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from urllib.parse import urlsplit


class TargetNotAllowed(ValueError):
    pass


def opt_in(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def allow_private_networks() -> bool:
    return opt_in("SCAN_ALLOW_PRIVATE_NETWORKS")


def allow_evasion() -> bool:
    return opt_in("SCAN_ALLOW_EVASION")


def _unsafe_address(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return not ip.is_global


def _local_hostname(host: str) -> bool:
    name = host.rstrip(".").lower()
    return name == "localhost" or name.endswith(
        (".localhost", ".local", ".internal", ".home.arpa")
    )


async def _resolve_host(host: str, port: int) -> set[str]:
    loop = asyncio.get_running_loop()
    try:
        resolved = await loop.getaddrinfo(
            host, port, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise TargetNotAllowed(
            "target hostname could not be resolved"
        ) from exc
    return {item[4][0] for item in resolved}


async def validate_target_url(url: str, *, via_proxy: bool = False) -> None:
    """Reject schemes, embedded credentials and non-public destinations.

    Every redirect hop must be validated separately. This is an application
    guard, not a replacement for an egress firewall: browser subresources and
    DNS pinning still need to be enforced by the execution network profile.

    When requests go through a trusted external proxy, hostname resolution
    happens at the proxy. Local DNS is often polluted or unable to resolve
    scam/phishing domains, so a local resolution failure or non-public answer
    must not block the proxy from resolving the real address. Literal unsafe
    IPs and local-only hostnames remain blocked.
    """
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise TargetNotAllowed("only http and https targets are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise TargetNotAllowed("credentials in target URLs are not allowed")
    host = parsed.hostname
    if not host:
        raise TargetNotAllowed("target URL has no hostname")
    try:
        parsed.port
    except ValueError as exc:
        raise TargetNotAllowed("target URL has an invalid port") from exc

    if allow_private_networks():
        return
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        if _local_hostname(host):
            raise TargetNotAllowed("local hostnames are disabled")
        if via_proxy:
            return
        addresses = await _resolve_host(host, parsed.port or 443)
        if not addresses or any(_unsafe_address(address) for address in addresses):
            raise TargetNotAllowed("target resolves to a non-public address")
    else:
        if _unsafe_address(str(literal)):
            raise TargetNotAllowed("private or special-use target addresses are disabled")
