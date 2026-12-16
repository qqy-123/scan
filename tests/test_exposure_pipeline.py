from __future__ import annotations

import asyncio

import pytest

from app import exposure, store
from app.read_models.exposure_deep import iter_candidates


class _FakeClient:
    async def aclose(self):
        return None


def _seed_scan_targets(count: int) -> tuple[int, int]:
    project_id = store.create_project("exposure-bounded")
    store.add_targets(
        project_id,
        [f"https://host-{index}.example.com" for index in range(count)],
        "test",
    )
    run_id = store.create_exposure_run(
        project_id, {"kinds": ["js"], "scope": "all"}
    )
    return project_id, run_id


def test_exposure_snapshot_ignores_targets_added_after_submit(db):
    project_id, run_id = _seed_scan_targets(2)
    original_ids = [row["id"] for row in store.pending_exposure_targets(run_id)]
    assert store.get_exposure_run(run_id)["total"] == 2

    store.add_targets(project_id, ["https://late.example.com"], "test")
    pending = store.pending_exposure_targets(run_id, limit=20)
    assert [row["id"] for row in pending] == original_ids

    assert store.complete_exposure_target(run_id, original_ids[0]) is True
    assert store.complete_exposure_target(run_id, original_ids[0]) is False
    assert store.get_exposure_run(run_id)["done"] == 1
    assert [row["id"] for row in store.pending_exposure_targets(run_id)] == [
        original_ids[1]
    ]


def test_deleting_target_reconciles_active_exposure_progress(db):
    project_id, run_id = _seed_scan_targets(2)
    targets = store.list_targets(project_id)
    assert store.complete_exposure_target(run_id, targets[0]["id"]) is True

    store.delete_target(targets[1]["id"])
    run = store.get_exposure_run(run_id)
    assert run["total"] == 1
    assert run["done"] == 1
    assert store.pending_exposure_targets(run_id) == []


def test_run_exposure_uses_bounded_batches_and_target_workers(db, monkeypatch):
    _, run_id = _seed_scan_targets(9)
    calls: list[str] = []
    active = 0
    max_active = 0
    seen_batches: list[int] = []
    real_pending = store.pending_exposure_targets

    def pending(run_id, *, after_id=0, limit=200):
        rows = real_pending(run_id, after_id=after_id, limit=limit)
        seen_batches.append(limit)
        return rows

    async def fake_js_scan(url, client, dict_urls=None):
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        calls.append(url)
        await asyncio.sleep(0.01)
        active -= 1
        return [{
            "kind": "js",
            "url": f"{url}/app.js",
            "source": "app.js",
            "status_code": 200,
            "title": "ok",
            "hint": "point:api",
            "surface": 1,
        }]

    monkeypatch.setattr(exposure, "EXPOSURE_BATCH_SIZE", 3)
    monkeypatch.setattr(exposure, "EXPOSURE_TARGET_WORKERS", 2)
    monkeypatch.setattr(store, "pending_exposure_targets", pending)
    monkeypatch.setattr(exposure.probe, "make_client", lambda: _FakeClient())
    monkeypatch.setattr(exposure, "js_scan", fake_js_scan)

    asyncio.run(exposure.run_exposure(run_id))

    run = store.get_exposure_run(run_id)
    assert run["status"] == "done"
    assert run["done"] == 9
    assert run["found"] == 9
    assert len(calls) == 9
    assert max_active == 2
    assert seen_batches and max(seen_batches) == 3
    assert seen_batches.count(3) >= 3


def test_exposure_retry_resumes_without_repeating_completed_targets(
    db, monkeypatch
):
    _, run_id = _seed_scan_targets(4)
    calls: list[str] = []
    should_fail = True

    async def fake_js_scan(url, client, dict_urls=None):
        calls.append(url)
        if should_fail and url.endswith("host-1.example.com"):
            raise RuntimeError("interrupted")
        return [{
            "kind": "js",
            "url": f"{url}/app.js",
            "source": "app.js",
            "status_code": 200,
            "title": "ok",
            "hint": "point:api",
            "surface": 1,
        }]

    monkeypatch.setattr(exposure, "EXPOSURE_BATCH_SIZE", 4)
    monkeypatch.setattr(exposure, "EXPOSURE_TARGET_WORKERS", 1)
    monkeypatch.setattr(exposure.probe, "make_client", lambda: _FakeClient())
    monkeypatch.setattr(exposure, "js_scan", fake_js_scan)

    with pytest.raises(RuntimeError, match="interrupted"):
        asyncio.run(exposure.run_exposure(run_id))
    assert store.get_exposure_run(run_id)["status"] == "failed"
    assert store.get_exposure_run(run_id)["done"] == 1

    should_fail = False
    asyncio.run(exposure.run_exposure(run_id))
    run = store.get_exposure_run(run_id)
    assert run["status"] == "done"
    assert run["done"] == 4
    assert calls.count("https://host-0.example.com") == 1
    assert calls.count("https://host-1.example.com") == 2


def test_deep_candidates_are_priority_ordered_and_joined_to_targets(db):
    project_id = store.create_project("deep-order")
    store.add_targets(
        project_id,
        ["https://app.example.com", "https://other.test"],
        "test",
    )
    targets = store.list_targets(project_id)
    run_id = store.create_exposure_run(
        project_id, {"kinds": ["js"], "scope": "all"}
    )
    rows = [
        (targets[0]["id"], "js", "https://app.example.com/app.js", "point:api", 0),
        (targets[0]["id"], "dir", "https://app.example.com/admin", "other", 0),
        (targets[0]["id"], "point", "https://app.example.com/api", "point:api", 1),
        (targets[0]["id"], "host", "https://sub.example.com/login", "other", 0),
        (targets[1]["id"], "js", "https://other.test/app.js", "other", 0),
    ]
    for target_id, kind, url, hint, surface in rows:
        store.save_exposure_result(run_id, target_id, {
            "kind": kind,
            "url": url,
            "source": "test",
            "hint": hint,
            "surface": surface,
        })

    candidates = list(iter_candidates(run_id))
    assert [row["url"] for row in candidates[:3]] == [
        "https://app.example.com/api",
        "https://app.example.com/admin",
        "https://sub.example.com/login",
    ]
    assert all(row["target_url"] for row in candidates)


def test_deep_scan_streams_candidates_and_preserves_probe_response(
    db, monkeypatch
):
    project_id = store.create_project("deep-stream")
    store.add_targets(project_id, ["https://app.example.com"], "test")
    target = store.list_targets(project_id)[0]
    run_id = store.create_exposure_run(
        project_id, {"kinds": ["js"], "scope": "all"}
    )
    store.save_exposure_result(run_id, target["id"], {
        "kind": "js",
        "url": "https://app.example.com/app.js",
        "source": "test",
        "hint": "point:api",
        "surface": 0,
    })
    store.save_exposure_result(run_id, target["id"], {
        "kind": "dir",
        "url": "https://app.example.com/admin",
        "source": "test",
        "hint": "other",
        "surface": 0,
    })
    store.save_exposure_result(run_id, target["id"], {
        "kind": "js",
        "url": "https://evil.test/out-of-scope.js",
        "source": "test",
        "hint": "point:api",
        "surface": 1,
    })

    fetched: list[str] = []

    async def fake_fetch(client, url, retry=True):
        fetched.append(url)
        return {
            "alive": True,
            "status_code": 200,
            "final_url": url,
            "title": "ok",
            "server": "test",
            "headers": {"content-type": "text/html"},
            "html": f"<html><body>body-{url}</body></html>",
            "error": None,
        }

    real_settings = store.get_settings

    def settings():
        cfg = real_settings()
        cfg.update(screenshot=False, active_probe=False)
        return cfg

    monkeypatch.setattr(exposure, "DEEP_PROBE_BATCH", 2)
    monkeypatch.setattr(exposure, "DEEP_GROUP_WORKERS", 1)
    monkeypatch.setattr(exposure.probe, "make_client", lambda: _FakeClient())
    monkeypatch.setattr(exposure.probe, "fetch", fake_fetch)
    monkeypatch.setattr(store, "get_settings", settings)
    monkeypatch.setattr(
        store,
        "list_exposure_results",
        lambda *_args, **_kwargs: pytest.fail("full result load must not run"),
    )
    monkeypatch.setattr(
        store,
        "list_targets",
        lambda *_args, **_kwargs: pytest.fail("full target load must not run"),
    )

    asyncio.run(exposure.run_deep_scan(run_id, limit=1, fingerprint=False))

    run = store.get_exposure_run(run_id)
    assert run["deep_status"] == "done"
    assert run["deep_done"] == 2
    assert set(fetched) == {
        "https://app.example.com/admin",
        "https://app.example.com/app.js",
    }
    rows = {row["url"]: row for row in store.iter_exposure_results(run_id)}
    for url in fetched:
        stored = store.exposure_row_response(rows[url]["id"])
        assert "HTTP/1.1 200" in stored["response"]
        assert "body-" in stored["response"]
    out_of_scope = store.exposure_row_response(
        rows["https://evil.test/out-of-scope.js"]["id"]
    )
    assert out_of_scope["response"] is None


def test_create_exposure_api_counts_alive_targets_and_persists_snapshot(
    logged_in
):
    project_id = store.create_project("api-exposure")
    store.add_targets(
        project_id,
        [
            "https://alive.example.com",
            "https://dead.example.com",
            "https://unscanned.example.com",
        ],
        "test",
    )
    targets = store.list_targets(project_id)
    scan_id = store.create_scan(project_id, "full", {"scope": "all"})
    for target, alive in ((targets[0], 1), (targets[1], 0)):
        store.save_result({
            "scan_id": scan_id,
            "target_id": target["id"],
            "url": target["url"],
            "alive": alive,
            "fingerprints": [],
        })

    response = logged_in.post(
        f"/api/projects/{project_id}/exposure",
        json={"scope": "alive", "kinds": ["js"], "auto_deep": False},
    )
    assert response.status_code == 200
    run_id = response.json()["id"]
    assert response.json()["total"] == 1
    assert [row["id"] for row in store.pending_exposure_targets(run_id)] == [
        targets[0]["id"]
    ]
    duplicate = logged_in.post(
        f"/api/projects/{project_id}/exposure",
        json={"scope": "alive", "kinds": ["js"], "auto_deep": False},
    )
    assert duplicate.status_code == 409

    conn = store._conn()
    job = conn.execute(
        "SELECT max_attempts FROM jobs WHERE kind='exposure' AND entity_id=?",
        (run_id,),
    ).fetchone()
    conn.close()
    assert job["max_attempts"] == 3
