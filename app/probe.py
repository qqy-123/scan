import asyncio
import hashlib
import re
import ssl
import time
from urllib.parse import urljoin

import httpx
from socksio.exceptions import SOCKSError

from .net.clients import SCAN_UA as UA
from .net.clients import make_target_client
from .net.policy import TargetNotAllowed, validate_target_url
from .net.proxy_pool import RotatingProxyClient, parse_proxy_list

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.S | re.I)
RETRYABLE_TRANSPORT_ERRORS = (
    "ConnectTimeout",
    "ConnectError",
    "PoolTimeout",
    "ProxyError",
    "RemoteProtocolError",
)
MAX_PROBE_BYTES = 500_000


def _title(html: str) -> str:
    m = TITLE_RE.search(html)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


async def _get_bounded(
    client: httpx.AsyncClient, url: str
) -> httpx.Response:
    timeout = client.timeout
    total_timeout = (
        (timeout.connect or 8) + (timeout.read or 15) + 5
    )
    request = httpx.Request("GET", url)

    async def read() -> httpx.Response:
        async with client.stream("GET", url) as response:
            chunks: list[bytes] = []
            total = 0
            async for chunk in response.aiter_bytes():
                if total < MAX_PROBE_BYTES:
                    piece = chunk[:MAX_PROBE_BYTES - total]
                    chunks.append(piece)
                    total += len(piece)
                if total >= MAX_PROBE_BYTES:
                    break
            body = b"".join(chunks)
            headers = httpx.Headers(
                (key, value)
                for key, value in response.headers.multi_items()
                if key.lower() not in {"content-encoding", "content-length"}
            )
            headers["content-length"] = str(len(body))
            return httpx.Response(
                response.status_code,
                headers=headers,
                content=body,
                extensions=dict(response.extensions),
                request=response.request,
            )

    try:
        return await asyncio.wait_for(read(), timeout=total_timeout)
    except asyncio.TimeoutError as exc:
        raise httpx.ReadTimeout(
            "total request timeout", request=request
        ) from exc


async def fetch(client: httpx.AsyncClient, url: str,
                retry: bool = True) -> dict:
    """Fetch a URL; returns response details + raw materials for fingerprinting.

    URL without scheme tries https first, then http. retry=False makes the
    connect-failure retry single-shot (used by confirmation passes that are
    themselves the retry layer).
    """
    candidates = (
        [f"https://{url}", f"http://{url}"]
        if "://" not in url
        else [url]
    )
    last_err = None
    outer_retry = not getattr(client, "is_rotating_pool", False)
    via_proxy = bool(getattr(client, "is_rotating_pool", False))
    # connect-level failures deserve one retry: under browser-capture load a
    # wave of connects can starve past the timeout and mass-mark live targets
    # dead. Read/write errors stay single-shot.
    for attempt in range(2 if retry and outer_retry else 1):
        for cand in candidates:
            start = time.monotonic()
            used_proxy = None
            try:
                current = cand
                for _ in range(6):
                    if via_proxy:
                        await validate_target_url(current, via_proxy=True)
                    else:
                        await validate_target_url(current)
                    if (
                        hasattr(client, "stream")
                        and not getattr(client, "is_rotating_pool", False)
                    ):
                        resp = await _get_bounded(client, current)
                    else:
                        resp = await client.get(current)
                    used_proxy = resp.extensions.get("scan_proxy") or used_proxy
                    if resp.status_code not in {301, 302, 303, 307, 308}:
                        break
                    location = resp.headers.get("location")
                    if not location:
                        break
                    current = urljoin(str(resp.url), location)
                else:
                    raise TargetNotAllowed("too many redirects")
                elapsed = int((time.monotonic() - start) * 1000)
                body = resp.text[:500_000]
                return {
                    "alive": True,
                    "status_code": resp.status_code,
                    "final_url": str(resp.url),
                    "title": _title(body),
                    "server": resp.headers.get("server", ""),
                    "elapsed_ms": elapsed,
                    "headers": dict(resp.headers),
                    "cookies": dict(resp.cookies),
                    "html": body,
                    "error": None,
                    "proxy": used_proxy,
                }
            except (httpx.HTTPError, SOCKSError, TargetNotAllowed) as e:
                last_err = f"{type(e).__name__}: {e}"
        if attempt or not last_err or not last_err.startswith(
            RETRYABLE_TRANSPORT_ERRORS
        ):
            break
        await asyncio.sleep(0.5)
    return {
        "alive": False,
        "status_code": None,
        "final_url": candidates[-1],
        "title": "",
        "server": "",
        "elapsed_ms": None,
        "headers": {},
        "cookies": {},
        "html": "",
        "error": last_err,
        "proxy": None,
    }


CANARY_URLS = (
    "https://www.gstatic.com/generate_204",
    "https://detectportal.firefox.com/success.txt",
)


async def canary_ok(client: httpx.AsyncClient, timeout: int = 6) -> bool:
    """True when the scanner's own egress reaches a well-known host. Before
    a dead-target confirmation wave this distinguishes 'targets dead' from
    'our uplink is down' — re-probing while offline just re-condemns live
    targets and burns the whole timeout budget."""

    async def hit(url: str) -> bool:
        try:
            await client.get(url, timeout=timeout)
            return True
        except Exception:
            return False

    return any(await asyncio.gather(*(hit(u) for u in CANARY_URLS)))


STATIC_PROBE_EXT = {
    "svg", "png", "jpg", "jpeg", "gif", "ico", "css", "js", "map", "json",
    "xml", "txt", "webp", "woff", "woff2", "ttf", "eot", "pdf", "zip",
}


def probe_is_fallback(path: str, resp: httpx.Response) -> bool:
    """SPA/static hosts answer EVERY path with 200 + index.html — a probe
    for a static-extension file answered as HTML is the fallback page,
    not the real file (existence probes would hit on every such host)."""
    name = path.rsplit("/", 1)[-1]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return ext in STATIC_PROBE_EXT and "html" in (
        resp.headers.get("content-type") or ""
    )


_NORM_WS = re.compile(r"\s+")
_NORM_URL = re.compile(r"https?://[^\s\"'<>\\]+", re.I)
_NORM_TOKEN = re.compile(r"[a-zA-Z0-9]{16,}")
_NORM_DIGITS = re.compile(r"\d+")


def _norm_probe_body(body: str, path: str) -> str:
    """Normalize a probe response for catch-all comparison: strip the
    requested path (echoed paths are the #1 probe false-positive), full
    URLs, whitespace, machine tokens (session ids, timestamps, hashes)
    and digits — leaving the stable semantic skeleton of the page."""
    text = body.replace(path, " ")
    text = _NORM_URL.sub(" ", text)
    text = _NORM_TOKEN.sub(" ", text)
    text = _NORM_DIGITS.sub(" ", text)
    return _NORM_WS.sub(" ", text)


async def probe_baseline(client: httpx.AsyncClient, base_url: str,
                         semaphore=None) -> str | None:
    """Catch-all calibration (ffuf/opendoor soft-404 technique): fetch a
    random nonexistent path once per host. If it returns <400, the host
    wildcard-serves content — return the normalized body so probe hits
    can be compared against it (same skeleton = fallback, not a hit)."""
    import secrets

    path = f"/{secrets.token_hex(8)}"
    url = base_url.rstrip("/") + path
    try:
        if semaphore:
            async with semaphore:
                r = await client.get(url)
        else:
            r = await client.get(url)
    except httpx.HTTPError:
        return None
    if r.status_code >= 400:
        return None
    return _norm_probe_body(r.text[:300_000], path)


def probe_matches_baseline(body: str, path: str, baseline: str) -> bool:
    """Probe response is the same catch-all page as the baseline when the
    normalized skeletons are identical or near-identical (>=0.97 covers
    shells embedding tokens the normalizer can't strip)."""
    import difflib

    norm = _norm_probe_body(body, path)
    if norm == baseline:
        return True
    if not norm or not baseline:
        return False
    return difflib.SequenceMatcher(
        None, norm, baseline).quick_ratio() >= 0.97


_LINK_ICON_RE = re.compile(
    r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]*>', re.I)
_HREF_RE = re.compile(r'href=["\']([^"\']+)["\']', re.I)


async def fetch_favicon_hash(client: httpx.AsyncClient, final_url: str,
                             html: str = "") -> str | None:
    """mmh3 hashes of every icon the page declares plus /favicon.ico —
    space-joined so fingerprint rules can match any source."""
    import base64
    from urllib.parse import urljoin, urlsplit

    import mmh3

    urls = []
    for tag in _LINK_ICON_RE.findall(html or ""):
        m = _HREF_RE.search(tag)
        if m:
            urls.append(urljoin(final_url, m.group(1)))
    p = urlsplit(final_url)
    urls.append(f"{p.scheme}://{p.netloc}/favicon.ico")

    out = []
    for u in dict.fromkeys(urls):
        try:
            resp = await client.get(u)
        except httpx.HTTPError:
            continue
        if resp.status_code == 200 and resp.content:
            out.append(str(mmh3.hash(base64.encodebytes(resp.content))))
    return " ".join(out) or None


async def sni_fetch(ip: str, host: str, scheme: str = "https",
                    path: str = "/", timeout: int = 8) -> dict | None:
    """Direct connection to `ip` speaking SNI/Host of `host` — the
    primitive for vhost collision and CDN-origin discovery. Always
    direct (never via proxy): the point is the IP itself."""
    if any(char in host for char in "\r\n /\\"):
        return None
    try:
        await validate_target_url(f"{scheme}://{ip}/")
    except TargetNotAllowed:
        return None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = asyncio.open_connection(
                ip, 443, ssl=ctx, server_hostname=host)
        else:
            conn = asyncio.open_connection(ip, 80)
        reader, writer = await asyncio.wait_for(conn, timeout)
    except Exception:
        return None
    try:
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\n"
            f"Accept: text/html,*/*;q=0.8\r\nConnection: close\r\n\r\n"
        )
        writer.write(req.encode())
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(400_000), timeout)
    except Exception:
        return None
    finally:
        try:
            writer.close()
        except Exception:
            pass
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except Exception:
        return None
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        if k.strip():
            headers[k.strip().lower()] = v.strip()
    if "chunked" in headers.get("transfer-encoding", ""):
        body = _dechunk(body)
    text = body.decode("utf-8", "ignore")
    m = TITLE_RE.search(text)
    return {
        "status": status,
        "title": re.sub(r"\s+", " ", m.group(1)).strip() if m else "",
        "length": len(body),
        "body_hash": hashlib.sha1(
            re.sub(r"\s+", "", text[:8000]).encode("utf-8", "ignore")
        ).hexdigest(),
        "server": headers.get("server", ""),
        "headers": headers,
        "html": text[:300_000],
    }


def _dechunk(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(data):
        nl = data.find(b"\r\n", pos)
        if nl < 0:
            break
        try:
            size = int(data[pos:nl].split(b";")[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        pos = nl + 2
        out += data[pos:pos + size]
        pos += size + 2
    return bytes(out)


def make_client() -> httpx.AsyncClient | RotatingProxyClient:
    from . import store

    cfg = store.get_settings()
    proxies = parse_proxy_list(cfg.get("proxy"))
    connect_timeout = cfg["connect_timeout"]
    read_timeout = cfg["read_timeout"]

    def factory(proxy: str):
        return make_target_client(
            proxy=proxy,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
        )

    if not proxies:
        return factory(None)
    return RotatingProxyClient(proxies, factory)
