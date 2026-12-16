"""Database-backed job state transitions.

The queue deliberately keeps leases and cancellation state in the database.
An API process never executes work, and a worker can disappear without
leaving its domain row permanently stuck in ``running``.
"""

from __future__ import annotations

import json
import time

from .. import store

QUEUED = "queued"
RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"
CANCELLED = "cancelled"
TERMINAL = frozenset({SUCCEEDED, FAILED, CANCELLED})


def enqueue(
    conn,
    *,
    kind: str,
    entity_id: int,
    idempotency_key: str,
    payload: dict | None = None,
    max_attempts: int = 1,
    available_at: int | None = None,
) -> int:
    """Insert a job using a caller-owned transaction and return its id."""
    existing = conn.execute(
        "SELECT id FROM jobs WHERE idempotency_key=?", (idempotency_key,)
    ).fetchone()
    if existing:
        return existing["id"]
    now = int(time.time())
    row = conn.execute(
        "INSERT INTO jobs(kind, entity_id, payload, idempotency_key, max_attempts,"
        " available_at) VALUES(?,?,?,?,?,?) RETURNING id",
        (
            kind,
            entity_id,
            json.dumps(payload or {}, ensure_ascii=False),
            idempotency_key,
            max(1, max_attempts),
            now if available_at is None else available_at,
        ),
    ).fetchone()
    return row["id"]


def _next_job(conn, now: int, kinds: set[str] | None) -> dict | None:
    params: list = [QUEUED, now]
    kind_sql = ""
    if kinds:
        ordered = sorted(kinds)
        kind_sql = f" AND kind IN ({','.join('?' for _ in ordered)})"
        params.extend(ordered)
    suffix = " FOR UPDATE SKIP LOCKED" if store.PG else ""
    row = conn.execute(
        "SELECT * FROM jobs WHERE status=? AND available_at<=? AND cancel_requested=0"
        f"{kind_sql} ORDER BY id LIMIT 1{suffix}",
        tuple(params),
    ).fetchone()
    return dict(row) if row else None


def claim(
    worker_id: str,
    *,
    lease_seconds: int = 60,
    kinds: set[str] | None = None,
) -> dict | None:
    now = int(time.time())
    conn = store._conn()
    try:
        if store.PG:
            row = _next_job(conn, now, kinds)
            if not row:
                conn.commit()
                return None
            claimed = conn.execute(
                "UPDATE jobs SET status=?, attempts=attempts+1, lease_owner=?,"
                " lease_expires=?, started_at=COALESCE(started_at,CURRENT_TIMESTAMP)"
                " WHERE id=? AND status=? RETURNING *",
                (RUNNING, worker_id, now + lease_seconds, row["id"], QUEUED),
            ).fetchone()
            conn.commit()
            return dict(claimed) if claimed else None

        # BEGIN IMMEDIATE serializes the select/then-update pair across
        # multiple worker processes using the SQLite deployment profile.
        conn.execute("BEGIN IMMEDIATE")
        row = _next_job(conn, now, kinds)
        if not row:
            conn.commit()
            return None
        conn.execute(
            "UPDATE jobs SET status=?, attempts=attempts+1, lease_owner=?,"
            " lease_expires=?, started_at=COALESCE(started_at,CURRENT_TIMESTAMP)"
            " WHERE id=? AND status=?",
            (RUNNING, worker_id, now + lease_seconds, row["id"], QUEUED),
        )
        conn.commit()
        claimed = conn.execute("SELECT * FROM jobs WHERE id=?", (row["id"],)).fetchone()
        return dict(claimed) if claimed else None
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def heartbeat(job_id: int, worker_id: str, lease_seconds: int = 60) -> dict | None:
    now = int(time.time())
    conn = store._conn()
    try:
        cur = conn.execute(
            "UPDATE jobs SET lease_expires=? WHERE id=? AND lease_owner=? AND status=?",
            (now + lease_seconds, job_id, worker_id, RUNNING),
        )
        if cur.rowcount == 0:
            conn.rollback()
            return None
        row = conn.execute(
            "SELECT cancel_requested FROM jobs WHERE id=?", (job_id,)
        ).fetchone()
        conn.commit()
        return {"cancel_requested": bool(row["cancel_requested"])}
    finally:
        conn.close()


def complete(job_id: int, worker_id: str) -> bool:
    conn = store._conn()
    try:
        cur = conn.execute(
            "UPDATE jobs SET status=?, lease_owner=NULL, lease_expires=NULL,"
            " finished_at=CURRENT_TIMESTAMP, last_error=NULL"
            " WHERE id=? AND lease_owner=? AND status=?",
            (SUCCEEDED, job_id, worker_id, RUNNING),
        )
        conn.commit()
        return cur.rowcount == 1
    finally:
        conn.close()


def fail(
    job_id: int,
    worker_id: str,
    error: str,
    *,
    cancelled: bool = False,
) -> str | None:
    now = int(time.time())
    conn = store._conn()
    try:
        row = conn.execute(
            "SELECT attempts, max_attempts, cancel_requested FROM jobs"
            " WHERE id=? AND lease_owner=? AND status=?",
            (job_id, worker_id, RUNNING),
        ).fetchone()
        if not row:
            conn.rollback()
            return None
        should_cancel = cancelled or bool(row["cancel_requested"])
        retry = not should_cancel and row["attempts"] < row["max_attempts"]
        if should_cancel:
            status = CANCELLED
        elif retry:
            status = QUEUED
        else:
            status = FAILED
        available_at = now + min(300, 2 ** max(0, row["attempts"] - 1)) if retry else now
        conn.execute(
            "UPDATE jobs SET status=?, available_at=?, lease_owner=NULL,"
            " lease_expires=NULL, last_error=?,"
            " finished_at=CASE WHEN ? IN (?,?) THEN CURRENT_TIMESTAMP ELSE finished_at END"
            " WHERE id=?",
            (
                status,
                available_at,
                error[:4000],
                status,
                FAILED,
                CANCELLED,
                job_id,
            ),
        )
        conn.commit()
        return status
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def request_cancel(job_id: int) -> str | None:
    conn = store._conn()
    try:
        row = conn.execute(
            "SELECT status FROM jobs WHERE id=?", (job_id,)
        ).fetchone()
        if not row or row["status"] in TERMINAL:
            return row["status"] if row else None
        if row["status"] == QUEUED:
            conn.execute(
                "UPDATE jobs SET status=?, cancel_requested=1,"
                " finished_at=CURRENT_TIMESTAMP WHERE id=?",
                (CANCELLED, job_id),
            )
            status = CANCELLED
        else:
            conn.execute(
                "UPDATE jobs SET cancel_requested=1 WHERE id=?", (job_id,)
            )
            status = RUNNING
        conn.commit()
        return status
    finally:
        conn.close()


def recover_expired(limit: int = 100) -> set[int]:
    """Expire dead leases. Returns terminal job ids so callers can fail their
    domain rows; retryable jobs go straight back to ``queued``."""
    now = int(time.time())
    conn = store._conn()
    terminal: set[int] = set()
    try:
        rows = conn.execute(
            "SELECT id, attempts, max_attempts, cancel_requested, kind, entity_id,"
            " lease_recoveries"
            " FROM jobs WHERE status=? AND lease_expires<=? LIMIT ?",
            (RUNNING, now, limit),
        ).fetchall()
        for row in rows:
            should_cancel = bool(row["cancel_requested"])
            lease_retry = row["lease_recoveries"] < 1
            retry = not should_cancel and (
                lease_retry or row["attempts"] < row["max_attempts"]
            )
            if should_cancel:
                status = CANCELLED
                terminal.add(row["id"])
            elif retry:
                status = QUEUED
            else:
                status = FAILED
                terminal.add(row["id"])
            conn.execute(
                "UPDATE jobs SET status=?, available_at=?, lease_owner=NULL,"
                " lease_expires=NULL, last_error=COALESCE(last_error, ?),"
                " attempts=CASE WHEN ? THEN"
                " CASE WHEN attempts>1 THEN attempts-1 ELSE 0 END ELSE attempts END,"
                " lease_recoveries=lease_recoveries+CASE WHEN ? THEN 1 ELSE 0 END,"
                " finished_at=CASE WHEN ? IN (?,?) THEN CURRENT_TIMESTAMP ELSE finished_at END"
                " WHERE id=? AND status=? AND lease_owner IS NOT NULL",
                (
                    status,
                    now if retry else now,
                    "worker lease expired",
                    retry,
                    lease_retry,
                    status,
                    FAILED,
                    CANCELLED,
                    row["id"],
                    RUNNING,
                ),
            )
        conn.commit()
        return terminal
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def release(job_id: int, worker_id: str, reason: str = "worker shutdown") -> bool:
    """Hand an unfinished lease back without consuming an application attempt."""
    now = int(time.time())
    conn = store._conn()
    try:
        cur = conn.execute(
            "UPDATE jobs SET status=?, available_at=?, lease_owner=NULL,"
            " lease_expires=NULL, attempts=CASE WHEN attempts>0 THEN attempts-1 ELSE 0 END,"
            " last_error=? WHERE id=? AND lease_owner=? AND status=?",
            (QUEUED, now, reason[:4000], job_id, worker_id, RUNNING),
        )
        conn.commit()
        return cur.rowcount == 1
    finally:
        conn.close()


def get(job_id: int) -> dict | None:
    conn = store._conn()
    try:
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_by_key(idempotency_key: str) -> dict | None:
    conn = store._conn()
    try:
        row = conn.execute(
            "SELECT * FROM jobs WHERE idempotency_key=?", (idempotency_key,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def active_for(kind: str, entity_id: int) -> dict | None:
    conn = store._conn()
    try:
        row = conn.execute(
            "SELECT * FROM jobs WHERE kind=? AND entity_id=?"
            " AND status IN (?,?) ORDER BY id DESC LIMIT 1",
            (kind, entity_id, QUEUED, RUNNING),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()
