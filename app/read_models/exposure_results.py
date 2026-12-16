"""Paged exposure result reads with server-side classification filters."""

from __future__ import annotations

import json

from .. import store
from .exposure_rules import TAG_LABELS, classify_exposure

MAX_PAGE_SIZE = 200
MAX_QUERY_LENGTH = 200

_RESULT_COLUMNS = """r.id, r.run_id, r.target_id, r.kind, r.url, r.source,
       r.status_code, r.title, r.length, r.hint, r.alive, r.surface,
       r.final_url, r.server, r.fingerprints, r.screenshot, r.protection,
       r.shot_sig, r.severity, r.tags, r.created_at,
       (r.response IS NOT NULL AND r.response != '') AS has_response,
       t.url AS target_url"""


def _like_pattern(query: str) -> str:
    escaped = (
        query.lower()
        .replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )
    return f"%{escaped}%"


def _decoded(row) -> dict:
    item = dict(row)
    item.pop("search_text", None)
    if item.get("severity") is None or item.get("tags") is None:
        classified = classify_exposure(item)
        item["severity"] = classified["severity"]
        item["tags"] = json.loads(classified["tags"])
    else:
        try:
            item["tags"] = json.loads(item["tags"] or "[]")
        except (TypeError, ValueError):
            item["tags"] = json.loads(classify_exposure(item)["tags"])
    return item


def _filters(
    *,
    query: str,
    code_lo: int | None,
    code_hi: int | None,
    surface: bool,
    severities: list[int],
    tags: list[str],
) -> tuple[list[str], list]:
    where: list[str] = []
    params: list = []
    if surface:
        where.append("r.surface=1")
    if severities:
        if any(value < 0 or value > 3 for value in severities):
            raise ValueError("invalid severity filter")
        placeholders = ",".join("?" for _ in set(severities))
        where.append(f"r.severity IN ({placeholders})")
        params.extend(sorted(set(severities)))
    if tags:
        if any(tag not in TAG_LABELS for tag in tags):
            raise ValueError("invalid tag filter")
        tag_where = []
        for tag in sorted(set(tags)):
            escaped = tag.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            tag_where.append("COALESCE(r.tags,'') LIKE ? ESCAPE '\\'")
            params.append(f'%"{escaped}"%')
        where.append("(" + " OR ".join(tag_where) + ")")
    if code_lo is not None and code_hi is not None:
        where.append("r.status_code BETWEEN ? AND ?")
        params.extend([code_lo, code_hi])
    query = query.strip()[:MAX_QUERY_LENGTH]
    if query:
        where.append("LOWER(COALESCE(r.search_text,'')) LIKE ? ESCAPE '\\'")
        params.append(_like_pattern(query))
    return where, params


def summary(run_id: int) -> dict | None:
    conn = store._conn()
    try:
        run_row = conn.execute(
            """SELECT e.*, p.name AS project_name
               FROM exposure_runs e
               LEFT JOIN projects p ON p.id=e.project_id
               WHERE e.id=?""",
            (run_id,),
        ).fetchone()
        if not run_row:
            return None
        run = dict(run_row)
        revision = int(run.get("results_revision") or 0)
        cached = None
        if run.get("facets_json"):
            try:
                candidate = json.loads(run["facets_json"])
                if candidate.get("revision") == revision:
                    cached = candidate
            except (TypeError, ValueError, AttributeError):
                cached = None
        if cached is None:
            counts = conn.execute(
                """SELECT COUNT(*) AS total,
                          COALESCE(SUM(CASE WHEN surface=1 THEN 1 ELSE 0 END),0)
                              AS surfaces
                   FROM exposure_results WHERE run_id=?""",
                (run_id,),
            ).fetchone()
            severity_rows = conn.execute(
                "SELECT severity, COUNT(*) AS n FROM exposure_results"
                " WHERE run_id=? GROUP BY severity",
                (run_id,),
            ).fetchall()
            tag_counts: dict[str, int] = {}
            last_id = 0
            while True:
                rows = conn.execute(
                    "SELECT id, tags FROM exposure_results"
                    " WHERE run_id=? AND id>? ORDER BY id LIMIT 1000",
                    (run_id, last_id),
                ).fetchall()
                if not rows:
                    break
                for row in rows:
                    last_id = row["id"]
                    try:
                        tags = json.loads(row["tags"] or "[]")
                    except (TypeError, ValueError):
                        tags = []
                    for tag in tags:
                        if tag in TAG_LABELS:
                            tag_counts[tag] = tag_counts.get(tag, 0) + 1
            cached = {
                "revision": revision,
                "total": int(counts["total"] or 0),
                "surfaces": int(counts["surfaces"] or 0),
                "severity_counts": {
                    str(int(row["severity"])): int(row["n"])
                    for row in severity_rows
                    if row["severity"] is not None
                },
                "tag_counts": tag_counts,
            }
            conn.execute(
                "UPDATE exposure_runs SET facets_json=?"
                " WHERE id=? AND results_revision=?",
                (json.dumps(cached, ensure_ascii=False), run_id, revision),
            )
            conn.commit()
    finally:
        conn.close()
    result = dict(run)
    result.pop("facets_json", None)
    result.pop("results_revision", None)
    result["options"] = json.loads(result["options"] or "{}")
    result["result_counts"] = {
        "total": cached["total"],
        "surfaces": cached["surfaces"],
    }
    result["severity_counts"] = cached["severity_counts"]
    result["tag_counts"] = cached["tag_counts"]
    return result


def page(
    run_id: int,
    *,
    cursor: str | None = None,
    limit: int = 20,
    query: str = "",
    code_lo: int | None = None,
    code_hi: int | None = None,
    surface: bool = False,
    severities: list[int] | None = None,
    tags: list[str] | None = None,
) -> dict | None:
    if not store.get_exposure_run(run_id):
        return None
    limit = max(1, min(int(limit), MAX_PAGE_SIZE))
    filters, params = _filters(
        query=query,
        code_lo=code_lo,
        code_hi=code_hi,
        surface=surface,
        severities=severities or [],
        tags=tags or [],
    )
    base = ["r.run_id=?"]
    base_params: list = [run_id, *params]
    page_where = [*base, *filters]
    page_params = list(base_params)
    if cursor is not None:
        try:
            before_id = int(cursor)
        except ValueError as exc:
            raise ValueError("invalid cursor") from exc
        page_where.append("r.id<?")
        page_params.append(before_id)
    conn = store._conn()
    try:
        rows = conn.execute(
            f"SELECT {_RESULT_COLUMNS}"
            " FROM exposure_results r LEFT JOIN targets t ON t.id=r.target_id"
            f" WHERE {' AND '.join(page_where)} ORDER BY r.id DESC LIMIT ?",
            (*page_params, limit + 1),
        ).fetchall()
        total = conn.execute(
            "SELECT COUNT(*) AS n FROM exposure_results r WHERE "
            + " AND ".join([*base, *filters]),
            tuple(base_params),
        ).fetchone()["n"]
    finally:
        conn.close()
    has_more = len(rows) > limit
    items = [_decoded(row) for row in rows[:limit]]
    return {
        "items": items,
        "next_cursor": str(items[-1]["id"]) if has_more and items else None,
        "has_more": has_more,
        "filtered_total": int(total),
        "limit": limit,
    }


def target_summary(target_id: int) -> dict | None:
    conn = store._conn()
    try:
        target = conn.execute(
            "SELECT id, project_id, url FROM targets WHERE id=?", (target_id,)
        ).fetchone()
        if not target:
            return None
        runs_raw = conn.execute(
            """SELECT e.id, e.status, e.started_at, e.finished_at
               FROM exposure_targets et
               JOIN exposure_runs e ON e.id=et.run_id
               WHERE et.target_id=?
               ORDER BY e.id DESC""",
            (target_id,),
        ).fetchall()
        counts = conn.execute(
            """SELECT COUNT(*) AS total,
                      COALESCE(SUM(CASE WHEN surface=1 THEN 1 ELSE 0 END),0)
                          AS surfaces
               FROM exposure_results WHERE target_id=?""",
            (target_id,),
        ).fetchone()
    finally:
        conn.close()
    runs = [dict(raw) for raw in runs_raw]
    return {
        "target": dict(target),
        "runs": runs,
        "result_counts": {
            "total": int(counts["total"] or 0),
            "surfaces": int(counts["surfaces"] or 0),
        },
    }


def target_page(
    target_id: int,
    *,
    cursor: str | None = None,
    limit: int = 10,
    query: str = "",
    code_lo: int | None = None,
    code_hi: int | None = None,
    surface: bool = False,
    severities: list[int] | None = None,
    tags: list[str] | None = None,
) -> dict | None:
    check = store._conn()
    try:
        exists = check.execute(
            "SELECT 1 FROM targets WHERE id=?", (target_id,)
        ).fetchone()
    finally:
        check.close()
    if not exists:
        return None
    limit = max(1, min(int(limit), MAX_PAGE_SIZE))
    filters, params = _filters(
        query=query,
        code_lo=code_lo,
        code_hi=code_hi,
        surface=surface,
        severities=severities or [],
        tags=tags or [],
    )
    base = ["r.target_id=?"]
    base_params: list = [target_id, *params]
    page_where = [*base, *filters]
    page_params = list(base_params)
    if cursor is not None:
        try:
            before_id = int(cursor)
        except ValueError as exc:
            raise ValueError("invalid cursor") from exc
        page_where.append("r.id<?")
        page_params.append(before_id)
    conn = store._conn()
    try:
        rows = conn.execute(
            f"SELECT {_RESULT_COLUMNS}, e.started_at AS run_started,"
            " e.finished_at AS run_finished"
            " FROM exposure_results r"
            " JOIN exposure_runs e ON e.id=r.run_id"
            " LEFT JOIN targets t ON t.id=r.target_id"
            f" WHERE {' AND '.join(page_where)} ORDER BY r.id DESC LIMIT ?",
            (*page_params, limit + 1),
        ).fetchall()
        total = conn.execute(
            "SELECT COUNT(*) AS n FROM exposure_results r WHERE "
            + " AND ".join([*base, *filters]),
            tuple(base_params),
        ).fetchone()["n"]
    finally:
        conn.close()
    has_more = len(rows) > limit
    items = [_decoded(row) for row in rows[:limit]]
    return {
        "items": items,
        "next_cursor": str(items[-1]["id"]) if has_more and items else None,
        "has_more": has_more,
        "filtered_total": int(total),
        "limit": limit,
    }


def diff(run_id: int) -> dict | None:
    """Compare two runs inside the database without loading either run."""
    conn = store._conn()
    try:
        run = conn.execute(
            "SELECT id, project_id FROM exposure_runs WHERE id=?", (run_id,)
        ).fetchone()
        if not run:
            return None
        previous = conn.execute(
            "SELECT id, finished_at FROM exposure_runs"
            " WHERE project_id=? AND status='done' AND id<?"
            " ORDER BY id DESC LIMIT 1",
            (run["project_id"], run_id),
        ).fetchone()
        if not previous:
            return {
                "prev": None,
                "new": [],
                "gone": [],
                "changed": [],
                "new_count": 0,
                "gone_count": 0,
                "changed_count": 0,
            }
        for table, rid in (
            ("_scan_diff_current", run_id),
            ("_scan_diff_previous", previous["id"]),
        ):
            conn.execute(
                f"""CREATE TEMP TABLE {table} AS
                    SELECT r.url, r.kind, r.hint, r.status_code, r.title,
                           r.surface, r.fingerprints
                    FROM exposure_results r
                    JOIN (
                        SELECT url, MAX(id) AS max_id
                        FROM exposure_results WHERE run_id=? GROUP BY url
                    ) latest ON latest.max_id=r.id""",
                (rid,),
            )
        counts = conn.execute(
            """SELECT
                   (SELECT COUNT(*) FROM _scan_diff_current c
                    LEFT JOIN _scan_diff_previous o ON o.url=c.url
                    WHERE o.url IS NULL) AS new_count,
                   (SELECT COUNT(*) FROM _scan_diff_previous o
                    LEFT JOIN _scan_diff_current c ON c.url=o.url
                    WHERE c.url IS NULL) AS gone_count,
                   (SELECT COUNT(*) FROM _scan_diff_current c
                    JOIN _scan_diff_previous o ON o.url=c.url
                    WHERE COALESCE(o.status_code,-1)<>COALESCE(c.status_code,-1)
                       OR COALESCE(o.title,'')<>COALESCE(c.title,'')
                       OR COALESCE(o.fingerprints,'')<>COALESCE(c.fingerprints,''))
                       AS changed_count"""
        ).fetchone()
        changed = [
            dict(row)
            for row in conn.execute(
                """SELECT c.url,
                          CASE WHEN o.status_code IS NULL THEN NULL
                               ELSE o.status_code END AS old_status,
                          c.status_code AS new_status,
                          CASE WHEN o.title IS NULL THEN NULL ELSE o.title END AS old_title,
                          c.title AS new_title
                   FROM _scan_diff_current c
                   JOIN _scan_diff_previous o ON o.url=c.url
                   WHERE COALESCE(o.status_code,-1)<>COALESCE(c.status_code,-1)
                      OR COALESCE(o.title,'')<>COALESCE(c.title,'')
                      OR COALESCE(o.fingerprints,'')<>COALESCE(c.fingerprints,'')
                   ORDER BY c.url LIMIT 200"""
            ).fetchall()
        ]
        new_rows = [
            dict(row)
            for row in conn.execute(
                """SELECT c.url, c.kind, c.hint, c.status_code, c.title, c.surface
                   FROM _scan_diff_current c
                   LEFT JOIN _scan_diff_previous o ON o.url=c.url
                   WHERE o.url IS NULL ORDER BY c.url LIMIT 500"""
            ).fetchall()
        ]
        gone_rows = [
            dict(row)
            for row in conn.execute(
                """SELECT o.url, o.kind, o.hint, o.status_code, o.title, o.surface
                   FROM _scan_diff_previous o
                   LEFT JOIN _scan_diff_current c ON c.url=o.url
                   WHERE c.url IS NULL ORDER BY o.url LIMIT 500"""
            ).fetchall()
        ]
        return {
            "prev": previous["id"],
            "prev_time": previous["finished_at"],
            "new": new_rows,
            "gone": gone_rows,
            "changed": changed,
            "new_count": int(counts["new_count"] or 0),
            "gone_count": int(counts["gone_count"] or 0),
            "changed_count": int(counts["changed_count"] or 0),
        }
    finally:
        conn.close()
