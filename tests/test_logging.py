from __future__ import annotations

import logging

from app.logging_config import RedactUrlFilter, configure_logging, redact_url


def test_redact_url_removes_query_fragment_and_credentials():
    assert (
        redact_url("https://user:pass@example.com:8443/app?token=secret#section")
        == "https://example.com:8443/app"
    )
    assert redact_url("https://example.com/path") == "https://example.com/path"


def test_redact_filter_sanitizes_log_record_args():
    record = logging.LogRecord(
        "httpx",
        logging.INFO,
        __file__,
        1,
        'HTTP Request: GET %s "HTTP/1.1 200 OK"',
        ("https://api.example.com/path?api_key=secret",),
        None,
    )
    assert RedactUrlFilter().filter(record)
    message = record.getMessage()
    assert "secret" not in message
    assert "?api_key" not in message
    assert "https://api.example.com/path" in message


def test_configure_logging_suppresses_httpx_info_and_installs_filter(monkeypatch):
    monkeypatch.setenv("SCAN_HTTP_LOG_LEVEL", "WARNING")
    logging.getLogger("httpx").setLevel(logging.INFO)
    logging.getLogger("httpcore").setLevel(logging.INFO)
    configure_logging(level="INFO")

    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING
    root = logging.getLogger()
    assert any(
        isinstance(flt, RedactUrlFilter)
        for handler in root.handlers
        for flt in handler.filters
    )
