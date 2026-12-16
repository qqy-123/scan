from __future__ import annotations

import asyncio

from app import store
from app.jobs import repository as jobs
from app.jobs.worker import Worker


def _scan_fixture(client) -> tuple[int, int]:
    project = client.post("/api/projects", json={"name": "durable"}).json()["id"]
    client.post(
        f"/api/projects/{project}/targets",
        json={"urls": "https://example.com"},
    )
    scan = client.post(f"/api/projects/{project}/scans", json={}).json()
    return project, scan["id"]


def test_scan_command_and_job_are_committed_together(logged_in):
    project, scan_id = _scan_fixture(logged_in)
    assert store.get_scan(scan_id)["status"] == "queued"
    job = jobs.get_by_key(f"scan:{scan_id}:initial")
    assert job["status"] == "queued"
    assert job["kind"] == "scan"
    assert job["entity_id"] == scan_id

    duplicate = logged_in.post(f"/api/projects/{project}/scans", json={})
    assert duplicate.status_code == 409
    assert jobs.get_by_key(f"scan:{scan_id + 1}:initial") is None


def test_queued_scan_can_be_cancelled_without_a_worker(logged_in):
    _, scan_id = _scan_fixture(logged_in)
    response = logged_in.post(f"/api/scans/{scan_id}/cancel")
    assert response.status_code == 200
    assert response.json()["status"] == "cancelled"
    assert store.get_scan(scan_id)["status"] == "cancelled"
    assert jobs.get_by_key(f"scan:{scan_id}:initial")["status"] == "cancelled"


def test_claim_heartbeat_complete_and_stale_owner(logged_in):
    _, scan_id = _scan_fixture(logged_in)
    claimed = jobs.claim("worker-a", lease_seconds=30)
    assert claimed["status"] == "running"
    assert claimed["attempts"] == 1
    assert jobs.heartbeat(claimed["id"], "worker-b") is None
    assert jobs.heartbeat(claimed["id"], "worker-a") == {"cancel_requested": False}
    assert jobs.complete(claimed["id"], "worker-b") is False
    assert jobs.complete(claimed["id"], "worker-a") is True
    assert jobs.get(claimed["id"])["status"] == "succeeded"
    assert store.get_scan(scan_id)["status"] == "queued"


def test_expired_lease_recovers_once_then_fails(db):
    conn = store._conn()
    job_id = jobs.enqueue(
        conn,
        kind="exposure",
        entity_id=1,
        idempotency_key="expiry-test",
        max_attempts=1,
    )
    conn.commit()
    conn.close()

    first = jobs.claim("dead-worker", lease_seconds=1)
    conn = store._conn()
    conn.execute("UPDATE jobs SET lease_expires=0 WHERE id=?", (job_id,))
    conn.commit()
    conn.close()
    assert jobs.recover_expired() == set()
    recovered = jobs.get(job_id)
    assert recovered["status"] == "queued"
    assert recovered["attempts"] == 0
    assert recovered["lease_recoveries"] == 1

    second = jobs.claim("dead-worker-2", lease_seconds=1)
    assert second["id"] == first["id"]
    conn = store._conn()
    conn.execute("UPDATE jobs SET lease_expires=0 WHERE id=?", (job_id,))
    conn.commit()
    conn.close()
    assert jobs.recover_expired() == {job_id}
    assert jobs.get(job_id)["status"] == "failed"


def test_legacy_in_process_runs_are_failed_but_durable_runs_are_preserved(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "upgrade.db")
    store.init()
    project_id = store.create_project("upgrade")
    other_project = store.create_project("durable-upgrade")
    conn = store._conn()
    legacy = conn.execute(
        "INSERT INTO scans(project_id,kind,options,total,status) "
        "VALUES(?,?,?,?,?) RETURNING id",
        (project_id, "full", "{}", 1, "running"),
    ).fetchone()["id"]
    durable = conn.execute(
        "INSERT INTO scans(project_id,kind,options,total,status) "
        "VALUES(?,?,?,?,?) RETURNING id",
        (other_project, "full", "{}", 1, "running"),
    ).fetchone()["id"]
    jobs.enqueue(
        conn,
        kind="scan",
        entity_id=durable,
        idempotency_key=f"scan:{durable}:initial",
    )
    conn.commit()
    conn.close()

    store.init()
    assert store.get_scan(legacy)["status"] == "failed"
    assert store.get_scan(durable)["status"] == "running"


def test_worker_executes_handler_and_completes_job(logged_in):
    _, scan_id = _scan_fixture(logged_in)
    handled = []

    async def handler(job, payload):
        handled.append((job["entity_id"], payload))
        store.set_scan_status(scan_id, "running", "test")
        store.finish_scan(scan_id, 0)

    worker = Worker({"scan": handler}, worker_id="test-worker", lease_seconds=2)
    assert asyncio.run(worker.run_until_idle()) == 1
    assert handled == [(scan_id, {})]
    assert store.get_scan(scan_id)["status"] == "done"
    assert jobs.get_by_key(f"scan:{scan_id}:initial")["status"] == "succeeded"


def test_running_job_is_cancelled_by_heartbeat(logged_in):
    _, scan_id = _scan_fixture(logged_in)
    entered = asyncio.Event()

    async def handler(job, payload):
        store.set_scan_status(scan_id, "running", "test")
        entered.set()
        await asyncio.Event().wait()

    async def scenario():
        worker = Worker({"scan": handler}, worker_id="cancel-worker", lease_seconds=1)
        job = await asyncio.to_thread(jobs.claim, worker.worker_id)
        task = asyncio.create_task(worker.execute(job))
        await entered.wait()
        assert jobs.request_cancel(job["id"]) == "running"
        await asyncio.wait_for(task, timeout=3)
        return job["id"]

    job_id = asyncio.run(scenario())
    assert jobs.get(job_id)["status"] == "cancelled"
    assert store.get_scan(scan_id)["status"] == "cancelled"


def test_handler_failure_requeues_then_can_succeed(logged_in):
    _, scan_id = _scan_fixture(logged_in)
    calls = 0

    async def handler(job, payload):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient")
        store.finish_scan(scan_id, 0)

    async def scenario():
        worker = Worker({"scan": handler}, worker_id="retry-worker", lease_seconds=2)
        job = await asyncio.to_thread(jobs.claim, worker.worker_id)
        await worker.execute(job)
        assert jobs.get(job["id"])["status"] == "queued"
        assert store.get_scan(scan_id)["status"] == "queued"
        conn = store._conn()
        conn.execute("UPDATE jobs SET available_at=0 WHERE id=?", (job["id"],))
        conn.commit()
        conn.close()
        assert await worker.run_until_idle() == 1

    asyncio.run(scenario())
    assert calls == 2
    assert jobs.get_by_key(f"scan:{scan_id}:initial")["status"] == "succeeded"


def test_scan_progress_upserts_are_idempotent(db):
    project_id = store.create_project("retry")
    store.add_targets(project_id, ["https://example.com"], "text")
    scan_id = store.create_scan(project_id, "full", {}, 1)
    result = {
        "scan_id": scan_id,
        "target_id": store.list_targets(project_id)[0]["id"],
        "url": "https://example.com",
        "alive": 0,
        "fingerprints": [],
    }
    first = store.save_result(result)
    result["alive"] = 1
    second = store.save_result(result)
    assert first == second
    rows = store.list_results(scan_id)
    assert len(rows) == 1
    assert rows[0]["alive"] == 1
    assert store.get_scan(scan_id)["done"] == 1


def test_worker_shutdown_releases_jobs_after_grace_period(logged_in):
    _, scan_id = _scan_fixture(logged_in)
    entered = asyncio.Event()

    async def handler(job, payload):
        store.set_scan_status(scan_id, "running", "test")
        entered.set()
        await asyncio.Event().wait()

    async def scenario():
        worker = Worker(
            {"scan": handler},
            worker_id="shutdown-worker",
            lease_seconds=5,
            poll_interval=0.01,
            shutdown_grace_seconds=0.05,
        )
        runner = asyncio.create_task(worker.run_forever())
        await asyncio.wait_for(entered.wait(), timeout=2)
        await worker.shutdown(grace_seconds=0.05)
        await asyncio.wait_for(runner, timeout=2)

    asyncio.run(scenario())
    job = jobs.get_by_key(f"scan:{scan_id}:initial")
    assert job["status"] == "queued"
    assert job["attempts"] == 0
    assert job["lease_owner"] is None
    assert store.get_scan(scan_id)["status"] == "queued"
