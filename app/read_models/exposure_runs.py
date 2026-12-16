"""Cursor-paginated exposure run history with active-task hints."""

from __future__ import annotations

from .. import store

MAX_PAGE_SIZE = 200


def runs_page(
    *,
    project_id: int | None = None,
    cursor: str | None = None,
    limit: int = 20,
) -> dict | None:
    if project_id is not None and not store.get_project(project_id):
        return None
    limit = max(1, min(int(limit), MAX_PAGE_SIZE))
    where: list[str] = []
    params: list = []
    if project_id is not None:
        where.append("e.project_id=?")
        params.append(project_id)
    filtered_where = " AND ".join(where) if where else "1=1"
    page_where = list(where)
    page_params = list(params)
    if cursor is not None:
        try:
            before_id = int(cursor)
        except ValueError as exc:
            raise ValueError("invalid cursor") from exc
        page_where.append("e.id<?")
        page_params.append(before_id)
    where_sql = " AND ".join(page_where) if page_where else "1=1"
    conn = store._conn()
    try:
        rows = conn.execute(
            """SELECT e.*, p.name AS project_name
               FROM exposure_runs e
               JOIN projects p ON p.id=e.project_id
               """
            + f"WHERE {where_sql} ORDER BY e.id DESC LIMIT ?",
            (*page_params, limit + 1),
        ).fetchall()
        total = conn.execute(
            "SELECT COUNT(*) AS n FROM exposure_runs e"
            + f" WHERE {filtered_where}",
            tuple(params),
        ).fetchone()["n"]
        active_count = conn.execute(
            "SELECT COUNT(*) AS n FROM exposure_runs e"
            + f" WHERE {filtered_where}"
            " AND (e.status IN ('queued','running')"
            " OR e.deep_status IN ('queued','running'))",
            tuple(params),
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
        "active_count": int(active_count or 0),
        "limit": limit,
    }
