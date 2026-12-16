"""Keyset-paginated scan result reads."""

from __future__ import annotations

import json

from .. import store

MAX_PAGE_SIZE = 200
MAX_QUERY_LENGTH = 200


def summary(scan_id: int) -> dict | None:
    scan = store.get_scan(scan_id)
    if not scan:
        return None
    conn = store._conn()
    try:
        counts = conn.execute(
            """SELECT COUNT(*) AS completed,
                      COALESCE(SUM(CASE WHEN alive=1 THEN 1 ELSE 0 END),0) AS alive,
                      COALESCE(SUM(CASE WHEN alive=0 THEN 1 ELSE 0 END),0) AS dead
               FROM results WHERE scan_id=?""",
            (scan_id,),
        ).fetchone()
    finally:
        conn.close()
    scan["options"] = json.loads(scan["options"] or "{}")
    scan["result_counts"] = dict(counts)
    return scan


def page(
    scan_id: int,
    *,
    cursor: str | None = None,
    limit: int = 20,
    state: str = "all",
    query: str = "",
    code_lo: int | None = None,
    code_hi: int | None = None,
) -> dict | None:
    if not store.get_scan(scan_id):
        return None
    limit = max(1, min(int(limit), MAX_PAGE_SIZE))
    query = query.strip()[:MAX_QUERY_LENGTH]
    where = ["scan_id=?"]
    params: list = [scan_id]
    if state == "alive":
        where.append("alive=1")
    elif state == "dead":
        where.append("alive=0")
    if code_lo is not None and code_hi is not None:
        where.append("status_code BETWEEN ? AND ?")
        params.extend([code_lo, code_hi])
    if query:
        escaped = (
            query.lower()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{escaped}%"
        where.append(
            "(LOWER(COALESCE(url,'')) LIKE ? ESCAPE '\\'"
            " OR LOWER(COALESCE(final_url,'')) LIKE ? ESCAPE '\\'"
            " OR LOWER(COALESCE(title,'')) LIKE ? ESCAPE '\\'"
            " OR LOWER(COALESCE(fingerprints,'')) LIKE ? ESCAPE '\\'"
            " OR LOWER(COALESCE(protection,'')) LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern] * 5)
    filtered_where = " AND ".join(where)
    page_params = list(params)
    if cursor is not None:
        try:
            before_id = int(cursor)
        except ValueError as exc:
            raise ValueError("invalid cursor") from exc
        where.append("id<?")
        page_params.append(before_id)
    conn = store._conn()
    try:
        rows = conn.execute(
            f"SELECT * FROM results WHERE {' AND '.join(where)}"
            " ORDER BY id DESC LIMIT ?",
            (*page_params, limit + 1),
        ).fetchall()
        total = conn.execute(
            f"SELECT COUNT(*) AS n FROM results WHERE {filtered_where}", tuple(params)
        ).fetchone()["n"]
    finally:
        conn.close()
    has_more = len(rows) > limit
    items = [dict(row) for row in rows[:limit]]
    return {
        "items": items,
        "next_cursor": str(items[-1]["id"]) if has_more and items else None,
        "has_more": has_more,
        "filtered_total": total,
        "limit": limit,
    }


def result_detail(result_id: int) -> dict | None:
    result = store.get_result(result_id)
    if not result:
        return None
    conn = store._conn()
    try:
        neighbors = conn.execute(
            "SELECT MAX(CASE WHEN id<? THEN id END) AS prev_id,"
            " MIN(CASE WHEN id>? THEN id END) AS next_id"
            " FROM results WHERE scan_id=?",
            (result_id, result_id, result["scan_id"]),
        ).fetchone()
    finally:
        conn.close()
    result["prev_id"] = neighbors["prev_id"]
    result["next_id"] = neighbors["next_id"]
    return result


def stats(scan_id: int) -> dict | None:
    """Aggregate fingerprint statistics without materialising result rows."""
    if not store.get_scan(scan_id):
        return None
    conn = store._conn()
    category_counts: dict[str, int] = {}
    fingerprint_counts: dict[str, int] = {}
    try:
        totals = conn.execute(
            "SELECT COUNT(*) AS total,"
            " COALESCE(SUM(CASE WHEN alive=1 THEN 1 ELSE 0 END),0) AS alive"
            " FROM results WHERE scan_id=?",
            (scan_id,),
        ).fetchone()
        last_id = 0
        while True:
            rows = conn.execute(
                "SELECT id, fingerprints FROM results"
                " WHERE scan_id=? AND id>? AND fingerprints IS NOT NULL"
                " AND fingerprints!='[]' ORDER BY id LIMIT 1000",
                (scan_id, last_id),
            ).fetchall()
            if not rows:
                break
            for row in rows:
                last_id = row["id"]
                try:
                    fingerprints = json.loads(row["fingerprints"])
                except (TypeError, ValueError):
                    continue
                if not isinstance(fingerprints, list):
                    continue
                for item in fingerprints:
                    if not isinstance(item, dict):
                        continue
                    category = item.get("category")
                    name = item.get("name")
                    if category:
                        category_counts[category] = category_counts.get(category, 0) + 1
                    if name:
                        fingerprint_counts[name] = fingerprint_counts.get(name, 0) + 1
    finally:
        conn.close()
    return {
        "total": int(totals["total"] or 0),
        "alive": int(totals["alive"] or 0),
        "by_category": category_counts,
        "top_fingerprints": sorted(
            fingerprint_counts.items(), key=lambda item: (-item[1], item[0])
        )[:20],
    }
