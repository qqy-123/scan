"""Async worker runtime for durable scan commands."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import socket
import time
import uuid
from collections.abc import Awaitable, Callable

from .. import exposure, pipeline, store, traffic
from ..logging_config import configure_logging
from . import repository as jobs

log = logging.getLogger("scan.worker")
Handler = Callable[[dict, dict], Awaitable[None]]


async def _run_scan(job: dict, _payload: dict) -> None:
    await pipeline.run_scan(job["entity_id"])


async def _reverify_scan(job: dict, _payload: dict) -> None:
    await pipeline.reverify_scan(job["entity_id"])


async def _run_exposure(job: dict, _payload: dict) -> None:
    await exposure.run_exposure(job["entity_id"])


async def _run_deep_scan(job: dict, payload: dict) -> None:
    await exposure.run_deep_scan(
        job["entity_id"],
        int(payload.get("limit") or 120),
        fingerprint=payload.get("fingerprint"),
    )


DEFAULT_HANDLERS: dict[str, Handler] = {
    "scan": _run_scan,
    "reverify": _reverify_scan,
    "exposure": _run_exposure,
    "deep_scan": _run_deep_scan,
}


def _set_domain_status(job: dict, status: str) -> None:
    kind = job["kind"]
    entity_id = job["entity_id"]
    if kind in {"scan", "reverify"}:
        if status in {"queued", "cancelled"}:
            store.set_scan_status(entity_id, status, "queued" if status == "queued" else None)
        else:
            store.fail_scan(entity_id)
    elif kind == "exposure":
        if status in {"queued", "cancelled"}:
            store.set_exposure_status(
                entity_id, status, "queued" if status == "queued" else None
            )
        else:
            store.fail_exposure(entity_id)
    elif kind == "deep_scan":
        if status in {"queued", "cancelled"}:
            store.set_exposure_deep_status(entity_id, status)
        else:
            store.fail_exposure_deep(entity_id)


class Worker:
    def __init__(
        self,
        handlers: dict[str, Handler] | None = None,
        *,
        worker_id: str | None = None,
        concurrency: int = 2,
        lease_seconds: int = 60,
        poll_interval: float = 0.5,
        kinds: set[str] | None = None,
        shutdown_grace_seconds: float = 20,
    ):
        self.handlers = handlers or DEFAULT_HANDLERS
        self.worker_id = worker_id or (
            f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
        )
        self.concurrency = max(1, concurrency)
        self.lease_seconds = max(1, lease_seconds)
        self.poll_interval = max(0.05, poll_interval)
        self.kinds = kinds
        self.shutdown_grace_seconds = max(0.0, shutdown_grace_seconds)
        self.stop_event = asyncio.Event()
        self.shutting_down = False
        self.stop_deadline: float | None = None

    async def _recover(self) -> None:
        terminal = await asyncio.to_thread(jobs.recover_expired)
        for job_id in terminal:
            job = await asyncio.to_thread(jobs.get, job_id)
            if job:
                status = jobs.CANCELLED if job["status"] == jobs.CANCELLED else jobs.FAILED
                await asyncio.to_thread(_set_domain_status, job, status)

    async def execute(self, job: dict) -> None:
        handler = self.handlers.get(job["kind"])
        if handler is None:
            outcome = await asyncio.to_thread(
                jobs.fail,
                job["id"],
                self.worker_id,
                f"no handler registered for job kind {job['kind']}",
            )
            if outcome == jobs.FAILED:
                await asyncio.to_thread(_set_domain_status, job, jobs.FAILED)
            return

        current = asyncio.current_task()
        assert current is not None
        lease_lost = False

        async def monitor_lease() -> None:
            nonlocal lease_lost
            while True:
                await asyncio.sleep(self.lease_seconds / 3)
                state = await asyncio.to_thread(
                    jobs.heartbeat,
                    job["id"],
                    self.worker_id,
                    self.lease_seconds,
                )
                if state is None:
                    lease_lost = True
                    current.cancel()
                    return
                if state["cancel_requested"]:
                    current.cancel()
                    return

        monitor = asyncio.create_task(monitor_lease())
        try:
            payload = json.loads(job.get("payload") or "{}")
            await handler(job, payload)
            completed = await asyncio.to_thread(
                jobs.complete, job["id"], self.worker_id
            )
            if not completed:
                log.warning("job %s completed after losing its lease", job["id"])
        except asyncio.CancelledError:
            if lease_lost:
                log.warning("job %s stopped after losing its lease", job["id"])
                return
            if self.shutting_down:
                released = await asyncio.to_thread(
                    jobs.release, job["id"], self.worker_id
                )
                if released:
                    await asyncio.to_thread(_set_domain_status, job, jobs.QUEUED)
                return
            outcome = await asyncio.to_thread(
                jobs.fail,
                job["id"],
                self.worker_id,
                "cancelled",
                cancelled=True,
            )
            if outcome == jobs.CANCELLED:
                await asyncio.to_thread(_set_domain_status, job, jobs.CANCELLED)
        except Exception as exc:
            log.exception("job %s (%s) failed", job["id"], job["kind"])
            outcome = await asyncio.to_thread(
                jobs.fail,
                job["id"],
                self.worker_id,
                f"{type(exc).__name__}: {exc}",
            )
            if outcome in {jobs.QUEUED, jobs.FAILED, jobs.CANCELLED}:
                await asyncio.to_thread(_set_domain_status, job, outcome)
        finally:
            monitor.cancel()
            try:
                await monitor
            except asyncio.CancelledError:
                pass

    async def run_until_idle(self, max_jobs: int = 100) -> int:
        """Deterministic drain used by tests and one-shot maintenance runs."""
        await self._recover()
        handled = 0
        while handled < max_jobs:
            job = await asyncio.to_thread(
                jobs.claim,
                self.worker_id,
                lease_seconds=self.lease_seconds,
                kinds=self.kinds,
            )
            if not job:
                break
            await self.execute(job)
            handled += 1
        return handled

    async def run_forever(self) -> None:
        active: set[asyncio.Task] = set()
        while not self.stop_event.is_set() or active:
            await self._recover()
            while not self.stop_event.is_set() and len(active) < self.concurrency:
                job = await asyncio.to_thread(
                    jobs.claim,
                    self.worker_id,
                    lease_seconds=self.lease_seconds,
                    kinds=self.kinds,
                )
                if not job:
                    break
                task = asyncio.create_task(self.execute(job))
                active.add(task)
            if not active:
                try:
                    await asyncio.wait_for(
                        self.stop_event.wait(), timeout=self.poll_interval
                    )
                except TimeoutError:
                    pass
                continue
            timeout = self.poll_interval
            if self.stop_deadline is not None:
                remaining = self.stop_deadline - time.monotonic()
                if remaining <= 0:
                    for task in active:
                        task.cancel()
                    await asyncio.gather(*active, return_exceptions=True)
                    active.clear()
                    break
                timeout = min(timeout, remaining)
            done, active = await asyncio.wait(
                active,
                timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in done:
                task.result()

    async def shutdown(self, grace_seconds: float = 20) -> None:
        self.request_stop(grace_seconds)

    def request_stop(self, grace_seconds: float | None = None) -> None:
        if not self.stop_event.is_set():
            self.shutting_down = True
            grace = (
                self.shutdown_grace_seconds
                if grace_seconds is None
                else max(0.0, grace_seconds)
            )
            self.stop_deadline = time.monotonic() + grace
        self.stop_event.set()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="scan durable job worker")
    parser.add_argument("--once", action="store_true", help="drain current jobs and exit")
    parser.add_argument(
        "--concurrency",
        type=int,
        default=int(os.environ.get("SCAN_WORKER_CONCURRENCY", "2")),
    )
    parser.add_argument(
        "--lease-seconds",
        type=int,
        default=int(os.environ.get("SCAN_JOB_LEASE_SECONDS", "60")),
    )
    parser.add_argument(
        "--kinds",
        default="",
        help="comma-separated job kinds to consume",
    )
    parser.add_argument(
        "--shutdown-grace-seconds",
        type=float,
        default=float(os.environ.get("SCAN_WORKER_SHUTDOWN_GRACE_SECONDS", "20")),
    )
    return parser


async def _main(args: argparse.Namespace) -> None:
    store.init()
    traffic.SHOT_DIR.mkdir(exist_ok=True)
    kinds = {item.strip() for item in args.kinds.split(",") if item.strip()} or None
    worker = Worker(
        concurrency=args.concurrency,
        lease_seconds=args.lease_seconds,
        kinds=kinds,
        shutdown_grace_seconds=args.shutdown_grace_seconds,
    )
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, worker.request_stop)
    try:
        if args.once:
            await worker.run_until_idle()
        else:
            await worker.run_forever()
    finally:
        store.close_pool()


def main() -> None:
    configure_logging()
    asyncio.run(_main(build_parser().parse_args()))


if __name__ == "__main__":
    main()
