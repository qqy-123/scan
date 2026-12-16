from __future__ import annotations

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

_SPEC = spec_from_file_location(
    "export_clash_proxies",
    Path(__file__).resolve().parent.parent / "tools" / "export_clash_proxies.py",
)
assert _SPEC and _SPEC.loader
_MODULE = module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
proxies_from_clash_document = _MODULE.proxies_from_clash_document


def test_clash_exporter_keeps_directly_supported_proxies():
    document = {
        "proxies": [
            {
                "name": "socks",
                "type": "socks5",
                "server": "1.2.3.4",
                "port": 1080,
            },
            {
                "name": "socks4",
                "type": "socks5",
                "server": "1.2.3.5",
                "port": 1080,
                "version": 4,
            },
            {
                "name": "socks4a",
                "type": "socks5",
                "server": "1.2.3.6",
                "port": 1080,
                "version": "4a",
            },
            {
                "name": "auth-http",
                "type": "http",
                "server": "5.6.7.8",
                "port": 8080,
                "username": "user",
                "password": "p@ss",
            },
            {
                "name": "node",
                "type": "vless",
                "server": "9.9.9.9",
                "port": 443,
            },
        ]
    }

    urls, skipped = proxies_from_clash_document(document)

    assert urls == [
        "socks5h://1.2.3.4:1080",
        "socks4://1.2.3.5:1080",
        "socks4a://1.2.3.6:1080",
        "http://user:p%40ss@5.6.7.8:8080",
    ]
    assert skipped == {"vless": 1}
