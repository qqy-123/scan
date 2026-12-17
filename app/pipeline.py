import asyncio
import json
import os
import uuid
from urllib.parse import urlsplit

from . import bypass, probe, store, traffic
from . import fingerprint as fp
from .net.policy import allow_evasion
from .net.proxy_pool import first_proxy

PROBE_CONCURRENCY = 50
BROWSER_CONCURRENCY = 4
SCAN_BATCH_SIZE = max(1, min(2000, int(os.environ.get("SCAN_BATCH_SIZE", "200"))))
ENRICH_WORKERS = max(1, min(64, int(os.environ.get("SCAN_ENRICH_WORKERS", "8"))))
DEEP_PROBE_CONCURRENCY = max(
    1,
    min(16, int(os.environ.get("SCAN_PROBE_PATH_CONCURRENCY", "4"))),
)
FAVICON_TIMEOUT = max(
    3.0, float(os.environ.get("SCAN_FAVICON_TIMEOUT", "15"))
)
DEEP_PROBE_TIMEOUT = max(
    10.0, float(os.environ.get("SCAN_PROBE_DEEP_TIMEOUT", "90"))
)


async def run_scan(scan_id: int):
    """probe liveness -> browser traffic capture (+screenshot) -> fingerprint
    (passive signals + packet URLs + active probe) -> protection check."""
    scan = store.get_scan(scan_id)
    if not scan:
        return
    opts = json.loads(scan["options"])
    store.start_scan(scan_id)

    cfg = store.get_settings()
    concurrency = opts.get("concurrency") or cfg["concurrency"] or PROBE_CONCURRENCY
    probe_sem = asyncio.Semaphore(concurrency)
    shot_sem = asyncio.Semaphore(
        cfg["browser_concurrency"] or BROWSER_CONCURRENCY
    )
    client = probe.make_client()
    enrich_queue: asyncio.Queue[tuple[dict, dict] | None] = asyncio.Queue(
        maxsize=max(ENRICH_WORKERS, min(SCAN_BATCH_SIZE, concurrency * 2))
    )
    enrich_error: Exception | None = None

    async def probe_only(target):
        """Phase 1: pure liveness probe — cheap IO-bound connects get the
        box to themselves; no browser CPU competing to starve them into
        false ConnectTimeout verdicts."""
        async with probe_sem:
            resp = await probe.fetch(client, target["url"])
        if not resp["alive"]:
            await asyncio.to_thread(
                store.save_result, _base_result(scan_id, target, resp)
            )
            return None
        return target, resp

    async def enrich(survivor):
        """Phase 2: capture + fingerprint for a confirmed-alive target."""
        target, resp = survivor
        await _finish_alive(scan, opts, cfg, client, shot_sem, probe_sem,
                            target, resp)

    async def enrich_worker():
        nonlocal enrich_error
        while True:
            survivor = await enrich_queue.get()
            if survivor is None:
                enrich_queue.task_done()
                return
            try:
                if enrich_error is None:
                    await enrich(survivor)
            except Exception as exc:
                if enrich_error is None:
                    enrich_error = exc
            finally:
                enrich_queue.task_done()

    enrich_tasks = [
        asyncio.create_task(enrich_worker(), name=f"scan-enrich-{index}")
        for index in range(ENRICH_WORKERS)
    ]
    try:
        after_id = 0
        while True:
            batch = await asyncio.to_thread(
                store.pending_scan_targets,
                scan_id,
                after_id=after_id,
                limit=SCAN_BATCH_SIZE,
            )
            if not batch:
                break
            after_id = batch[-1]["id"]
            survivors = await asyncio.gather(
                *(probe_only(target) for target in batch)
            )
            for survivor in survivors:
                if survivor is not None:
                    await enrich_queue.put(survivor)
            if enrich_error is not None:
                raise enrich_error
        for _ in enrich_tasks:
            await enrich_queue.put(None)
        await asyncio.gather(*enrich_tasks)
        if enrich_error is not None:
            raise enrich_error

        # confirmation pass: a wave of DNS/connect flakes shouldn't condemn
        # live assets — re-probe every dead row once at lower concurrency and
        # revive survivors in place (result stays the latest row per target)
        await _reverify_dead(scan, opts, cfg)

        alive_count = await asyncio.to_thread(store.count_alive, scan_id)
        await asyncio.to_thread(store.finish_scan, scan_id, alive_count)
    except Exception:
        await asyncio.to_thread(store.fail_scan, scan_id)
        raise
    finally:
        for task in enrich_tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*enrich_tasks, return_exceptions=True)
        await client.aclose()


def _base_result(scan_id, target, resp):
    return {
        "scan_id": scan_id,
        "target_id": target["id"],
        "url": target["url"],
        "alive": 1 if resp["alive"] else 0,
        "status_code": resp["status_code"],
        "final_url": resp["final_url"],
        "title": resp["title"],
        "server": resp["server"],
        "elapsed_ms": resp["elapsed_ms"],
        "fingerprints": [],
        "screenshot": None,
        "protection": None,
        "error": resp["error"],
    }


async def _finish_alive(scan, opts, cfg, client, shot_sem, probe_sem,
                        target, resp, row_id=None):
    """Post-alive pipeline: capture + signals + fingerprints + protection.
    row_id given -> update an existing (previously dead) row in place."""
    scan_id = scan["id"]
    result = _base_result(scan_id, target, resp)
    want_fp = opts.get("fingerprint", cfg["fingerprint"])
    # no fingerprint pass -> skip the rendered signal collection too
    js_g = fp.js_globals() if want_fp else []
    dom_s = fp.dom_selectors() if want_fp else {}
    signals = None
    shot_name = None
    cap = None
    capture_proxy = resp.get("proxy") or first_proxy(cfg.get("proxy"))
    if not capture_proxy and hasattr(client, "pick_proxy"):
        capture_proxy = await client.pick_proxy()

    # browser pass: traffic + rendered signals + screenshot.
    # capture is retried once — navigation races are the common
    # transient failure and a live target should always get its shot
    if opts.get("screenshot", cfg["screenshot"]):
        cap = {"ok": False, "error": "not attempted"}
        for attempt in range(2):
            async with shot_sem:
                shot_name = f"{scan_id}_{uuid.uuid4().hex[:10]}.png"
                cap = await traffic.capture(
                    resp["final_url"],
                    traffic.SHOT_DIR / shot_name,
                    js_g,
                    dom_s,
                    proxy=capture_proxy,
                )
            if cap["ok"]:
                break
            if hasattr(client, "pick_proxy"):
                alternate = await client.pick_proxy(
                    exclude={capture_proxy} if capture_proxy else None
                )
                if alternate:
                    capture_proxy = alternate
        if cap["ok"]:
            if cap.get("screenshot", True):
                result["screenshot"] = shot_name
            else:
                shot_name = None
            signals = fp.signals_from_capture(cap, resp)
            if cap.get("title"):
                result["title"] = cap["title"]
        else:
            result["error"] = f"browser: {cap['error']}"
            shot_name = None

    if want_fp:
        # fallback: httpx signals only
        if signals is None:
            try:
                favicon_hash = await asyncio.wait_for(
                    probe.fetch_favicon_hash(
                        client, resp["final_url"], resp.get("html", "")
                    ),
                    timeout=FAVICON_TIMEOUT,
                )
            except asyncio.TimeoutError:
                favicon_hash = None
            signals = fp.signals_from_response(resp, favicon_hash)

        matched = fp.match(signals)
        hits = list(matched["hits"])

        # active probe: extra requests on characteristic paths
        if opts.get("active_probe", cfg["active_probe"]) and \
                matched["candidates"]:
            base = resp["final_url"]
            home, deep = fp.probe_plan(
                matched["candidates"],
                cfg.get("fp_probe_budget", 80))
            home_resp = {
                "status": resp["status_code"],
                "headers": resp["headers"],
                "body": (cap or {}).get("html") or resp["html"],
            }
            for rule, pth in home:
                h = fp.evaluate_probe(rule, pth, home_resp)
                if h:
                    hits.append(h)
            baseline = (await probe.probe_baseline(
                client, base, probe_sem)) if deep else None
            try:
                hits.extend(await asyncio.wait_for(
                    _probe_deep_paths(
                        client, base, deep, baseline, probe_sem
                    ),
                    timeout=DEEP_PROBE_TIMEOUT,
                ))
            except asyncio.TimeoutError:
                pass

        fps = fp.postprocess(hits)
        result["fingerprints"] = fps
        prot = [h["name"] for h in fps if h["category"] == "防护页"]
        result["protection"] = ",".join(prot) if prot else None

        # front protection detected? try alternate routes to the real service
        if prot and allow_evasion():
            bp = await bypass.find_bypass(client, resp["final_url"],
                                          resp.get("html", ""))
            if bp:
                bresp = bypass.resp_to_dict(bp["resp"], bp["url"])
                result["protection"] += f"→bypass:{bp['mode']}"
                bsignals = None
                if opts.get("screenshot", cfg["screenshot"]):
                    shot_name = f"{scan_id}_{uuid.uuid4().hex[:10]}.png"
                    async with shot_sem:
                        cap = await traffic.capture(
                            bp["url"], traffic.SHOT_DIR / shot_name,
                            js_g, dom_s,
                            headers=bp["headers"],
                            proxy=capture_proxy)
                    if cap["ok"]:
                        if cap.get("screenshot", True):
                            result["screenshot"] = shot_name
                        bsignals = fp.signals_from_capture(cap, bresp)
                bfps = await bypass.refingerprint(client, bresp, bsignals)
                if bfps:
                    result["fingerprints"] = bfps
    if row_id:
        await asyncio.to_thread(store.update_result, row_id, result)
    else:
        await asyncio.to_thread(store.save_result, result)


async def _probe_deep_paths(client, base: str, deep: list,
                            baseline: str | None, probe_sem) -> list[dict]:
    """Fetch deep-probe paths with a per-target concurrency bound."""
    path_sem = asyncio.Semaphore(DEEP_PROBE_CONCURRENCY)

    async def probe_one(path: str, rules: list) -> list[dict]:
        async with path_sem:
            if any(r.get("probe_root") for r in rules):
                u = urlsplit(base)
                root = f"{u.scheme}://{u.netloc}"
            else:
                root = base.rstrip("/")
            probe_url = root + "/" + path.lstrip("/")
            try:
                async with probe_sem:
                    r = await client.get(probe_url)
                if r.status_code >= 400 or \
                        probe.probe_is_fallback(path, r) or \
                        (baseline is not None and
                         probe.probe_matches_baseline(
                             r.text[:300_000], path, baseline)):
                    return []
                presp = {"status": r.status_code,
                         "headers": dict(r.headers),
                         "body": r.text[:300_000]}
                out = []
                for rule in rules:
                    hit = fp.evaluate_probe(rule, path, presp)
                    if hit:
                        out.append(hit)
                return out
            except Exception:
                return []

    groups = await asyncio.gather(
        *(probe_one(path, rules) for path, rules in deep)
    )
    return [hit for group in groups for hit in group]


async def _reverify_dead(scan, opts, cfg) -> int:
    """Re-probe this scan's dead rows; revive survivors through the full
    post-alive pipeline in place. Returns the number revived — used both
    by run_scan's confirmation pass and the manual reverify endpoint.

    Rounds: scam/phish targets flap on minute scales and this box's
    egress has short outage windows — a single wave can miss an entire
    up-cycle. Repeat up to 3 rounds while revivals keep coming, with a
    settle gap so the next round sees a different flap window."""
    client = probe.make_client()
    # dead re-probes are cheap TCP attempts (no body, no browser) — run them
    # at full scan concurrency, and skip fetch's built-in retry: this pass
    # IS the retry on top of the main wave's two attempts
    sem = asyncio.Semaphore(cfg["concurrency"] or 50)
    shot_sem = asyncio.Semaphore(
        cfg["browser_concurrency"] or BROWSER_CONCURRENCY)
    revived = 0

    async def confirm(row):
        """Re-probe only — no browser work inside, so revive captures
        can't starve the remaining dead-target checks."""
        async with sem:
            resp = await probe.fetch(client, row["url"], retry=False)
        return (row, resp)

    async def revive(s):
        row, resp = s
        t = {"id": row["target_id"], "url": row["url"]}
        await _finish_alive(scan, opts, cfg, client, shot_sem, sem,
                            t, resp, row_id=row["id"])

    try:
        for rnd in range(3):
            first = await asyncio.to_thread(
                store.dead_results_page,
                scan["id"],
                after_id=0,
                limit=1,
            )
            if not first:
                break
            # uplink sanity gate: if the scanner itself can't reach the net
            # the whole wave would re-condemn live targets — bail instead
            if not await probe.canary_ok(client):
                await asyncio.sleep(20)
                if not await probe.canary_ok(client):
                    break
            after_id = 0
            checked = 0
            timeoutish_count = 0
            round_revived = 0
            while True:
                dead = await asyncio.to_thread(
                    store.dead_results_page,
                    scan["id"],
                    after_id=after_id,
                    limit=SCAN_BATCH_SIZE,
                )
                if not dead:
                    break
                after_id = dead[-1]["id"]
                res = await asyncio.gather(*(confirm(row) for row in dead))
                checked += len(res)
                hits = []
                for row, resp in res:
                    if resp["alive"]:
                        hits.append((row, resp))
                    elif "Timeout" in (resp["error"] or ""):
                        timeoutish_count += 1
                if hits:
                    await asyncio.gather(*(revive(hit) for hit in hits))
                    round_revived += len(hits)
            revived += round_revived
            # a wave that is mostly timeouts looks like congestion, not
            # death — refused/DNS-fail waves are genuinely dead
            timeoutish = checked and timeoutish_count > checked * 0.5
            if round_revived:
                if rnd < 2:
                    await asyncio.sleep(15)  # let flapped-down hosts recover
            elif timeoutish and rnd == 0:
                await asyncio.sleep(15)  # one mulligan for a congested wave
            else:
                break
    finally:
        await client.aclose()
    return revived


async def reverify_scan(scan_id: int):
    """Manual dead-target re-verification for a finished/failed scan — the
    same confirmation pass the auto pipeline runs, on demand (e.g. after a
    scan was killed mid-confirm by a restart or ran during an outage)."""
    scan = store.get_scan(scan_id)
    if not scan or scan["status"] == "running":
        return
    store.set_scan_status(scan_id, "running", "reverify")
    try:
        await _reverify_dead(scan, json.loads(scan["options"]), store.get_settings())
        alive = await asyncio.to_thread(store.count_alive, scan_id)
        await asyncio.to_thread(store.finish_scan, scan_id, alive)
    except Exception:
        await asyncio.to_thread(store.fail_scan, scan_id)
        raise
