from __future__ import annotations

import asyncio

from app import pipeline, store


class _FakeClient:
    async def aclose(self):
        return None


def _seed_project(count: int):
    project_id = store.create_project("bounded")
    urls = [f"https://host-{index}.example.com" for index in range(count)]
    store.add_targets(project_id, urls, "test")
    scan_id = store.create_scan(project_id, "full", {"scope": "all"}, count)
    return project_id, scan_id


def test_scan_snapshot_and_pending_targets_skip_saved_results(db):
    project_id, scan_id = _seed_project(5)
    targets = store.list_targets(project_id)
    assert store.get_scan(scan_id)["total"] == 5
    assert len(store.pending_scan_targets(scan_id, limit=2)) == 2

    store.save_result({
        "scan_id": scan_id,
        "target_id": targets[0]["id"],
        "url": targets[0]["url"],
        "alive": 0,
        "fingerprints": [],
    })
    pending = store.pending_scan_targets(scan_id, limit=20)
    assert len(pending) == 4
    assert targets[0]["id"] not in {row["id"] for row in pending}
    assert store.get_scan(scan_id)["done"] == 1


def test_run_scan_uses_bounded_batches(db, monkeypatch):
    _, scan_id = _seed_project(9)
    seen_batches: list[tuple[int, int]] = []
    real_pending = store.pending_scan_targets

    def pending(scan_id, *, after_id=0, limit=200):
        rows = real_pending(scan_id, after_id=after_id, limit=limit)
        seen_batches.append((limit, len(rows)))
        return rows

    async def fake_fetch(client, url, retry=True):
        dead = url.endswith(("0.example.com", "1.example.com"))
        return {
            "alive": not dead,
            "status_code": 200 if not dead else None,
            "final_url": url,
            "title": "ok",
            "server": "test",
            "elapsed_ms": 1,
            "error": None if not dead else "refused",
        }

    async def fake_finish(scan, opts, cfg, client, shot_sem, probe_sem, target, resp, row_id=None):
        await asyncio.to_thread(store.save_result, {
            "scan_id": scan["id"],
            "target_id": target["id"],
            "url": target["url"],
            "alive": 1,
            "status_code": 200,
            "final_url": target["url"],
            "fingerprints": [],
        })

    async def no_reverify(scan, opts, cfg):
        return 0

    monkeypatch.setattr(pipeline, "SCAN_BATCH_SIZE", 3)
    monkeypatch.setattr(pipeline, "ENRICH_WORKERS", 2)
    monkeypatch.setattr(store, "pending_scan_targets", pending)
    monkeypatch.setattr(pipeline.probe, "make_client", lambda: _FakeClient())
    monkeypatch.setattr(pipeline.probe, "fetch", fake_fetch)
    monkeypatch.setattr(pipeline, "_finish_alive", fake_finish)
    monkeypatch.setattr(pipeline, "_reverify_dead", no_reverify)

    asyncio.run(pipeline.run_scan(scan_id))
    scan = store.get_scan(scan_id)
    assert scan["status"] == "done"
    assert scan["done"] == 9
    assert scan["alive"] == 7
    assert max(limit for limit, _ in seen_batches) == 3
    assert len(seen_batches) >= 4


def test_retry_resumes_without_reprobing_completed_targets(db, monkeypatch):
    _, scan_id = _seed_project(4)
    probed: list[str] = []
    should_fail = True

    async def fake_fetch(client, url, retry=True):
        probed.append(url)
        return {
            "alive": True,
            "status_code": 200,
            "final_url": url,
            "title": "ok",
            "server": "test",
            "elapsed_ms": 1,
            "error": None,
        }

    async def fake_finish(scan, opts, cfg, client, shot_sem, probe_sem, target, resp, row_id=None):
        if should_fail and target["url"].endswith("host-1.example.com"):
            raise RuntimeError("interrupted")
        await asyncio.to_thread(store.save_result, {
            "scan_id": scan["id"],
            "target_id": target["id"],
            "url": target["url"],
            "alive": 1,
            "status_code": 200,
            "final_url": target["url"],
            "fingerprints": [],
        })

    async def no_reverify(scan, opts, cfg):
        return 0

    monkeypatch.setattr(pipeline, "SCAN_BATCH_SIZE", 2)
    monkeypatch.setattr(pipeline, "ENRICH_WORKERS", 1)
    monkeypatch.setattr(pipeline.probe, "make_client", lambda: _FakeClient())
    monkeypatch.setattr(pipeline.probe, "fetch", fake_fetch)
    monkeypatch.setattr(pipeline, "_finish_alive", fake_finish)
    monkeypatch.setattr(pipeline, "_reverify_dead", no_reverify)

    try:
        asyncio.run(pipeline.run_scan(scan_id))
    except RuntimeError:
        pass
    first_count = len(probed)
    assert first_count >= 2
    assert store.get_scan(scan_id)["status"] == "failed"

    should_fail = False
    asyncio.run(pipeline.run_scan(scan_id))
    assert probed.count("https://host-0.example.com") == 1
    assert len(probed) == 7
    assert store.get_scan(scan_id)["done"] == 4


def test_deep_probes_run_concurrently_with_bound(monkeypatch):
    active = 0
    peak = 0

    class FakeResponse:
        status_code = 200
        headers = {"content-type": "text/html"}
        text = "<html>ok</html>"

    class FakeClient:
        async def get(self, url):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.03)
            active -= 1
            return FakeResponse()

    def fake_evaluate(rule, path, response):
        return {"name": rule["name"], "path": path} if path == "/hit" else None

    monkeypatch.setattr(pipeline, "DEEP_PROBE_CONCURRENCY", 3)
    monkeypatch.setattr(pipeline.fp, "evaluate_probe", fake_evaluate)
    deep = [(f"/path-{index}", []) for index in range(9)]
    deep.append(("/hit", [{"name": "matched"}]))

    hits = asyncio.run(pipeline._probe_deep_paths(
        FakeClient(),
        "https://target.example.com",
        deep,
        None,
        asyncio.Semaphore(50),
    ))

    assert hits == [{"name": "matched", "path": "/hit"}]
    assert 1 < peak <= 3
