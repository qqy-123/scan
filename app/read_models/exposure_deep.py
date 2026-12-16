"""Bounded, priority-ordered candidate reads for exposure deep scans."""

from __future__ import annotations

from .. import store

DEEP_PRIORITY = {
    "cdn": 0,
    "host": 0,
    "vuln": 0,
    "sub": 1,
    "port": 1,
    "point": 2,
    "leak": 2,
    "url": 2,
    "dir": 3,
    "js": 4,
    "net": 5,
}
ENTRY_HINTS = {"entry", "point:login", "point:admin", "admin", "auth"}

_ENTRY_PATH_SEGMENTS = (
    "admin",
    "manage",
    "console",
    "backend",
    "backstage",
    "login",
    "signin",
    "portal",
    "sso",
    "dashboard",
    "phpmyadmin",
    "wp-admin",
)
_ENTRY_PATTERNS = tuple(
    pattern
    for segment in _ENTRY_PATH_SEGMENTS
    for pattern in (
        f"%/{segment}/%",
        f"%/{segment}.%",
        f"%/{segment}?%",
        f"%/{segment}",
    )
)
_HINT_ORDER = tuple(sorted(ENTRY_HINTS))
_ENTRY_CLAUSE = (
    "(LOWER(COALESCE(r.hint,'')) IN ("
    + ",".join("?" for _ in _HINT_ORDER)
    + ") OR "
    + " OR ".join("LOWER(r.url) LIKE ?" for _ in _ENTRY_PATTERNS)
    + ")"
)
_ENTRY_PARAMS = (*_HINT_ORDER, *_ENTRY_PATTERNS)
_KIND_ORDER = """CASE COALESCE(r.kind,'js')
    WHEN 'cdn' THEN 0 WHEN 'host' THEN 0 WHEN 'vuln' THEN 0
    WHEN 'sub' THEN 1 WHEN 'port' THEN 1
    WHEN 'point' THEN 2 WHEN 'leak' THEN 2 WHEN 'url' THEN 2
    WHEN 'dir' THEN 3 WHEN 'js' THEN 4 WHEN 'net' THEN 5
    ELSE 9 END"""
_CANDIDATE_SQL = f"""
SELECT r.id, r.target_id, r.kind, r.url, r.hint, r.surface,
       t.url AS target_url
FROM exposure_results r
JOIN targets t ON t.id=r.target_id
WHERE r.run_id=?
  AND (r.url LIKE 'http://%' OR r.url LIKE 'https://%')
ORDER BY
    CASE WHEN r.surface=1 THEN 0 ELSE 1 END,
    CASE WHEN {_ENTRY_CLAUSE} THEN 0 ELSE {_KIND_ORDER} END,
    r.url, r.id
"""


def iter_candidates(run_id: int, *, batch_size: int = 1000):
    """Yield in-scope candidate rows in priority order using one cursor.

    The caller can stop early, so a large run never needs to materialize all
    findings or target rows in Python.
    """
    batch_size = max(1, min(int(batch_size), 5000))
    conn = store._conn()
    cursor = None
    try:
        cursor = conn.execute(_CANDIDATE_SQL, (run_id, *_ENTRY_PARAMS))
        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break
            for raw in rows:
                yield dict(raw)
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        conn.close()
