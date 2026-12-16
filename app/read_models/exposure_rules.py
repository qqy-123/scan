"""Canonical classification for exposure findings.

The stored values are versioned by migration and recomputed whenever a deep
scan fills more fields on a row.
"""

from __future__ import annotations

import json
import re

TAG_LABELS = {
    "entry": "入口",
    "entryq": "疑似入口",
    "api": "API",
    "upload": "上传",
    "auth": "认证",
    "config": "配置",
    "debug": "调试",
    "leak": "泄露",
    "vuln": "漏洞",
    "point": "攻击点",
    "takeover": "接管",
    "origin": "源站",
    "host": "Host碰撞",
    "port": "端口",
    "sub": "子域",
    "url": "历史URL",
    "net": "测绘",
    "surface": "攻击面",
    "shot": "已截图",
}

_ENTRY_RE = re.compile(
    r"/(admin|manage|console|backend|backstage|login|signin|portal|sso|"
    r"dashboard|phpmyadmin|wp-admin)(/|\.|\?|$)",
    re.IGNORECASE,
)
_API_RE = re.compile(r"/api[/_.-]|\.api\.|^api\.|/v\d+(/|$)", re.IGNORECASE)
_HIGH_LEAK_RE = re.compile(
    r"rsa|private|aws|github|gitlab|token|jwt|secret|passw|jdbc|oss|s3|"
    r"shiro|cloud|aliyun|tencent|apikey|aksk|webhook",
    re.IGNORECASE,
)
_ADMIN_URL_RE = re.compile(
    r"(^|[/_.-])(admin|manager|manage|console|backend|backstage|druid|"
    r"phpmyadmin|nacos|actuator|jolokia|jenkins|sonar|weblogic|grafana|"
    r"kibana|harbor|rancher|zabbix|sentinel|xxl|apisix|portainer|minio|"
    r"elasticsearch|swagger|dubbo|nexus|gitlab|gitea|jumpserver|waf)"
    r"([/_.-?]|$)",
    re.IGNORECASE,
)


def _int(value) -> int | None:
    try:
        return int(value) if value is not None and value != "" else None
    except (TypeError, ValueError):
        return None


def tags_for(row: dict) -> list[str]:
    tags: list[str] = []
    hint = str(row.get("hint") or "")
    url = str(row.get("url") or "").lower()
    hint_head = hint.split(":", 1)[0]
    path = re.sub(r"^[a-z]+://[^/]+", "", url)
    status = _int(row.get("status_code"))
    is_page = (
        status is not None
        and status < 400
        and status != 204
        and bool(row.get("title") or row.get("screenshot") or row.get("surface"))
    )
    protection = str(row.get("protection") or "")
    blocked = bool(protection and "bypass" not in protection)
    if (
        is_page
        and not blocked
        and (
            hint == "entry"
            or hint in {"point:admin", "point:login"}
            or hint_head in {"admin", "auth"}
            or _ENTRY_RE.search(path)
        )
    ):
        tags.append("entry")
    if is_page:
        tags.append("entryq")
    if hint_head == "api" or hint == "point:api" or _API_RE.search(url):
        tags.append("api")
    if hint_head == "upload":
        tags.append("upload")
    if hint_head == "auth":
        tags.append("auth")
    if hint_head == "config":
        tags.append("config")
    if hint_head == "debug":
        tags.append("debug")
    if hint.startswith("leak:"):
        tags.append("leak")
    if hint.startswith("vuln:"):
        tags.append("vuln")
    if hint.startswith("point:"):
        tags.append("point")
    if hint == "takeover":
        tags.append("takeover")
    if hint == "origin" or row.get("kind") == "cdn":
        tags.append("origin")
    if row.get("kind") == "host":
        tags.append("host")
    if row.get("kind") == "port":
        tags.append("port")
    if row.get("kind") == "sub":
        tags.append("sub")
    if row.get("kind") == "url":
        tags.append("url")
    if row.get("kind") == "net":
        tags.append("net")
    if row.get("surface"):
        tags.append("surface")
    if row.get("screenshot"):
        tags.append("shot")
    return tags


def severity_for(row: dict) -> int:
    hint = str(row.get("hint") or "")
    url = str(row.get("url") or "").lower()
    if hint.startswith("vuln:"):
        return 0
    if hint == "point:admin":
        return 0
    if hint.startswith("leak:") and _HIGH_LEAK_RE.search(hint):
        return 0
    if row.get("surface") and _ADMIN_URL_RE.search(url):
        return 0
    if hint in {"takeover", "port:critical"}:
        return 0
    if hint in {"host:vhost", "origin"}:
        return 1
    if hint.startswith(("port:", "point:", "leak:")):
        return 1
    if row.get("surface"):
        return 1
    if _int(row.get("status_code")) is not None or _int(row.get("alive")) == 0:
        return 3
    return 2


def classify_exposure(row: dict) -> dict:
    tags = tags_for(row)
    fields = [
        row.get("url"),
        row.get("title"),
        row.get("hint"),
        row.get("source"),
        row.get("fingerprints"),
        row.get("target_url"),
        *(TAG_LABELS.get(tag, tag) for tag in tags),
    ]
    search_text = " ".join(str(value) for value in fields if value).lower()
    return {
        "severity": severity_for(row),
        "tags": json.dumps(tags, ensure_ascii=False),
        "search_text": search_text,
    }
