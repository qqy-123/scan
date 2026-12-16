"""Opaque, database-backed login sessions."""

from __future__ import annotations

import hashlib
import secrets
import time

SESSION_COOKIE = "scan_session"
DEFAULT_TTL_SECONDS = 12 * 60 * 60


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def expiry(ttl_seconds: int = DEFAULT_TTL_SECONDS) -> int:
    return int(time.time()) + ttl_seconds
