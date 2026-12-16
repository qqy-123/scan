"""Logging setup with URL secret redaction."""

from __future__ import annotations

import logging
import os
import re
from urllib.parse import urlsplit, urlunsplit

_URL_RE = re.compile(r"https?://[^\s\"'<>]+")


def redact_url(value: str) -> str:
    """Strip credentials, query strings and fragments from URLs in log text."""

    def replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        try:
            parts = urlsplit(raw)
        except ValueError:
            return raw
        if (
            not parts.username
            and not parts.password
            and not parts.query
            and not parts.fragment
        ):
            return raw
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, "", ""))

    return _URL_RE.sub(replace, value)


class RedactUrlFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str) and any(
            marker in record.msg for marker in ("?", "@", "#")
        ):
            record.msg = redact_url(record.msg)
        if isinstance(record.args, dict):
            record.args = {
                key: redact_url(value) if isinstance(value, str) else value
                for key, value in record.args.items()
            }
        elif record.args:
            record.args = tuple(
                redact_url(value) if isinstance(value, str) else value
                for value in record.args
            )
        return True


def _level(name: str, default: int) -> int:
    value = logging.getLevelName(name.strip().upper())
    return value if isinstance(value, int) else default


def configure_logging(level: str | None = None) -> None:
    logging.basicConfig(
        level=_level(level or os.environ.get("SCAN_LOG_LEVEL", "INFO"), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    redactor = RedactUrlFilter()
    for handler in logging.getLogger().handlers:
        if not any(isinstance(existing, RedactUrlFilter) for existing in handler.filters):
            handler.addFilter(redactor)
    http_level = _level(os.environ.get("SCAN_HTTP_LOG_LEVEL", "WARNING"), logging.WARNING)
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(http_level)
