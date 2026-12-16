"""Request security policy shared by HTTP middleware and login/logout routes."""

from __future__ import annotations

import os
from urllib.parse import urlsplit

from fastapi import Request

from .sessions import DEFAULT_TTL_SECONDS

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def session_ttl() -> int:
    raw = os.environ.get("SCAN_SESSION_TTL_SECONDS", str(DEFAULT_TTL_SECONDS))
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_TTL_SECONDS
    return max(300, min(value, 30 * 24 * 60 * 60))


def cookie_secure(request: Request) -> bool:
    # Fail closed: production cookies are Secure unless a developer explicitly
    # selects the documented local HTTP setting.
    default = request.url.scheme == "https"
    return _env_bool("SCAN_COOKIE_SECURE", default)


def _origin(value: str) -> str | None:
    if not value:
        return None
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return f"{parsed.scheme}://{parsed.netloc}".lower()


def _allowed_origins(request: Request) -> set[str]:
    allowed = {str(request.base_url).rstrip("/").lower()}
    for item in os.environ.get("SCAN_ALLOWED_ORIGINS", "").split(","):
        normalized = _origin(item.strip())
        if normalized:
            allowed.add(normalized)
    return allowed


def same_origin(request: Request) -> bool:
    """Reject cross-site cookie-authenticated writes.

    SameSite=Lax is the first layer. Checking Origin/Referer also covers
    deployments behind a shared parent domain or a browser with unusual
    cookie behavior.
    """
    source = request.headers.get("origin") or request.headers.get("referer")
    origin = _origin(source or "")
    return origin is not None and origin in _allowed_origins(request)
