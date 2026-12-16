"""Bounded project reads for the summary, target list, and scan history."""

from __future__ import annotations

from .. import store

MAX_PAGE_SIZE = 200
MAX_QUERY_LENGTH = 200

_LATEST_JOIN = (
    " LEFT JOIN results lr ON lr.id ="
    " (SELECT MAX(r2.id) FROM results r2 WHERE r2.target_id=t.id)"
)


def _like_pattern(query: str) -> str:
    escaped = (
        query.lower()
        .replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )
    return f"%{escaped}%"


def summary(project_id: int) -> dict | None:
    conn = store._conn()
    try:
        project = conn.execute(
            "SELECT * FROM projects WHERE id=?", (project_id,)
        ).fetchone()
        if not project:
            return None
        stats = conn.execute(
            """SELECT COUNT(*) AS target_count,
                      COALESCE(SUM(CASE WHEN lr.id IS NULL THEN 1 ELSE 0 END),0)
                          AS unscanned_count,
                      COALESCE(SUM(CASE WHEN lr.alive=1 THEN 1 ELSE 0 END),0)
                          AS alive_count,
                      COALESCE(SUM(CASE WHEN lr.alive=0 THEN 1 ELSE 0 END),0)
                          AS dead_count
               FROM targets t"""
            + _LATEST_JOIN
            + " WHERE t.project_id=?",
            (project_id,),
        ).fetchone()
        scan_count = conn.execute(
            "SELECT COUNT(*) AS n FROM scans WHERE project_id=?",
            (project_id,),
        ).fetchone()["n"]
        running = conn.execute(
            "SELECT * FROM scans WHERE project_id=?"
            " AND status IN ('queued','running') ORDER BY id DESC LIMIT 1",
            (project_id,),
        ).fetchone()
    finally:
        conn.close()
    result = dict(project)
    for key in (
        "target_count",
        "unscanned_count",
        "alive_count",
        "dead_count",
    ):
        result[key] = int(stats[key] or 0)
    result["scan_count"] = int(scan_count or 0)
    result["running"] = dict(running) if running else None
    return result


def targets_page(
    project_id: int,
    *,
    cursor: str | None = None,
    limit: int = 20,
    state: str = "all",
    query: str = "",
    code_lo: int | None = None,
    code_hi: int | None = None,
) -> dict | None:
    if not store.get_project(project_id):
        return None
    limit = max(1, min(int(limit), MAX_PAGE_SIZE))
    query = query.strip()[:MAX_QUERY_LENGTH]
    where = ["t.project_id=?"]
    params: list = [project_id]
    if state == "alive":
        where.append("lr.id IS NOT NULL AND lr.alive=1")
    elif state == "dead":
        where.append("lr.id IS NOT NULL AND lr.alive=0")
    elif state == "unscanned":
        where.append("lr.id IS NULL")
    if code_lo is not None and code_hi is not None:
        where.append("lr.status_code BETWEEN ? AND ?")
        params.extend([code_lo, code_hi])
    if query:
        pattern = _like_pattern(query)
        where.append(
            "(LOWER(COALESCE(t.url,'')) LIKE ? ESCAPE '\\'"
            " OR LOWER(COALESCE(lr.title,'')) LIKE ? ESCAPE '\\'"
            " OR LOWER(COALESCE(lr.fingerprints,'')) LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern] * 3)
    filtered_where = " AND ".join(where)
    page_params = list(params)
    if cursor is not None:
        try:
            after_id = int(cursor)
        except ValueError as exc:
            raise ValueError("invalid cursor") from exc
        where.append("t.id>?")
        page_params.append(after_id)
    page_where = " AND ".join(where)
    conn = store._conn()
    try:
        rows = conn.execute(
            """SELECT t.id, t.project_id, t.url, t.created_at,
                      i.source AS import_source, i.filename AS import_filename,
                      i.created_at AS imported_at,
                      lr.id AS latest_id, lr.scan_id AS latest_scan_id,
                      lr.url AS latest_url, lr.alive AS latest_alive,
                      lr.status_code AS latest_status_code,
                      lr.final_url AS latest_final_url,
                      lr.title AS latest_title, lr.server AS latest_server,
                      lr.elapsed_ms AS latest_elapsed_ms,
                      lr.fingerprints AS latest_fingerprints,
                      lr.screenshot AS latest_screenshot,
                      lr.protection AS latest_protection,
                      lr.error AS latest_error, lr.target_id AS latest_target_id
               FROM targets t
               LEFT JOIN target_imports i ON i.id=t.import_id"""
            + _LATEST_JOIN
            + f" WHERE {page_where} ORDER BY t.id ASC LIMIT ?",
            (*page_params, limit + 1),
        ).fetchall()
        total = conn.execute(
            "SELECT COUNT(*) AS n FROM targets t"
            + _LATEST_JOIN
            + f" WHERE {filtered_where}",
            tuple(params),
        ).fetchone()["n"]
    finally:
        conn.close()
    has_more = len(rows) > limit
    items = []
    for raw in rows[:limit]:
        row = dict(raw)
        latest_id = row.pop("latest_id")
        if latest_id is not None:
            row["latest"] = {
                "id": latest_id,
                "scan_id": row.pop("latest_scan_id"),
                "target_id": row.pop("latest_target_id"),
                "url": row.pop("latest_url"),
                "alive": row.pop("latest_alive"),
                "status_code": row.pop("latest_status_code"),
                "final_url": row.pop("latest_final_url"),
                "title": row.pop("latest_title"),
                "server": row.pop("latest_server"),
                "elapsed_ms": row.pop("latest_elapsed_ms"),
                "fingerprints": row.pop("latest_fingerprints"),
                "screenshot": row.pop("latest_screenshot"),
                "protection": row.pop("latest_protection"),
                "error": row.pop("latest_error"),
            }
        else:
            for key in (
                "latest_scan_id",
                "latest_target_id",
                "latest_url",
                "latest_alive",
                "latest_status_code",
                "latest_final_url",
                "latest_title",
                "latest_server",
                "latest_elapsed_ms",
                "latest_fingerprints",
                "latest_screenshot",
                "latest_protection",
                "latest_error",
            ):
                row.pop(key)
            row["latest"] = None
        items.append(row)
    return {
        "items": items,
        "next_cursor": str(items[-1]["id"]) if has_more and items else None,
        "has_more": has_more,
        "filtered_total": int(total),
        "limit": limit,
    }


def scans_page(
    project_id: int,
    *,
    cursor: str | None = None,
    limit: int = 20,
) -> dict | None:
    if not store.get_project(project_id):
        return None
    limit = max(1, min(int(limit), MAX_PAGE_SIZE))
    where = ["project_id=?"]
    params: list = [project_id]
    if cursor is not None:
        try:
            before_id = int(cursor)
        except ValueError as exc:
            raise ValueError("invalid cursor") from exc
        where.append("id<?")
        params.append(before_id)
    conn = store._conn()
    try:
        rows = conn.execute(
            f"SELECT * FROM scans WHERE {' AND '.join(where)}"
            " ORDER BY id DESC LIMIT ?",
            (*params, limit + 1),
        ).fetchall()
        total = conn.execute(
            "SELECT COUNT(*) AS n FROM scans WHERE project_id=?",
            (project_id,),
        ).fetchone()["n"]
    finally:
        conn.close()
    has_more = len(rows) > limit
    items = [dict(row) for row in rows[:limit]]
    return {
        "items": items,
        "next_cursor": str(items[-1]["id"]) if has_more and items else None,
        "has_more": has_more,
        "filtered_total": int(total),
        "limit": limit,
    }
