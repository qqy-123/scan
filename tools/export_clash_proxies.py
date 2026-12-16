#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
from collections import Counter
from pathlib import Path
from urllib.parse import quote

import yaml

SUPPORTED_CLASH_TYPES = {"http", "https", "socks4", "socks4a", "socks5", "socks5h"}


def default_clash_config() -> Path:
    env_path = os.environ.get("CLASH_CONFIG", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    home = Path.home()
    candidates = (
        home / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
        / "clash-verge.yaml",
        home / ".config/clash-verge/clash-verge.yaml",
        home / ".config/clash/config.yaml",
        home / ".config/mihomo/config.yaml",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def _format_proxy_url(proxy: dict) -> str | None:
    kind = str(proxy.get("type") or "").strip().lower()
    if kind not in SUPPORTED_CLASH_TYPES:
        return None
    server = str(proxy.get("server") or "").strip()
    port = proxy.get("port")
    if not server or port is None:
        return None
    try:
        port_number = int(port)
    except (TypeError, ValueError):
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in server and not server.startswith("["):
        server = f"[{server}]"
    if kind == "socks5":
        version = str(proxy.get("version") or "5").strip().lower()
        if version in {"4", "socks4"}:
            scheme = "socks4"
        elif version in {"4a", "socks4a"}:
            scheme = "socks4a"
        else:
            scheme = "socks5h"
    else:
        scheme = kind
    username = proxy.get("username")
    auth = ""
    if username is not None:
        auth = quote(str(username), safe="")
        password = proxy.get("password")
        if password is not None:
            auth += ":" + quote(str(password), safe="")
        auth += "@"
    return f"{scheme}://{auth}{server}:{port_number}"


def proxies_from_clash_document(document: dict) -> tuple[list[str], Counter[str]]:
    urls: list[str] = []
    seen: set[str] = set()
    skipped: Counter[str] = Counter()
    for proxy in document.get("proxies") or []:
        if not isinstance(proxy, dict):
            continue
        url = _format_proxy_url(proxy)
        if url is None:
            skipped[str(proxy.get("type") or "unknown").lower()] += 1
            continue
        if url not in seen:
            seen.add(url)
            urls.append(url)
    return urls, skipped


def main() -> int:
    parser = argparse.ArgumentParser(
        description="导出 Clash 配置中 scan 可直接使用的 HTTP/SOCKS5 代理节点"
    )
    parser.add_argument(
        "config",
        nargs="?",
        type=Path,
        default=None,
        help="clash-verge.yaml / config.yaml 路径（默认自动读取 Clash Verge）",
    )
    args = parser.parse_args()
    path = args.config.expanduser() if args.config else default_clash_config()
    if not path.is_file():
        raise SystemExit(f"找不到 Clash 配置文件：{path}")
    document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    urls, skipped = proxies_from_clash_document(document)
    for url in urls:
        print(url)
    detail = "，".join(f"{kind}={count}" for kind, count in sorted(skipped.items()))
    print(
        f"导出 {len(urls)} 个节点；跳过 {sum(skipped.values())} 个节点",
        end="",
        file=os.sys.stderr,
    )
    if detail:
        print(f"（{detail}）", file=os.sys.stderr)
    else:
        print(file=os.sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
