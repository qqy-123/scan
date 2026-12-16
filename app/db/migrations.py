"""Small, idempotent schema migration runner.

The project keeps compatibility with SQLite development installs and
PostgreSQL deployments, so migrations deliberately use the existing
dialect-aware connection facade rather than a second ORM metadata model.
"""

from __future__ import annotations

import json
import time

LATEST_VERSION = 6

# Columns introduced after the first public schema. Keeping this list in the
# baseline migration lets databases created by pre-migration releases adopt
# the version table without a manual dump/restore.
COMPATIBILITY_COLUMNS = (
    ("results", "protection TEXT"),
    ("exposure_results", "alive INTEGER"),
    ("exposure_results", "surface INTEGER"),
    ("exposure_results", "final_url TEXT"),
    ("exposure_results", "server TEXT"),
    ("exposure_results", "fingerprints TEXT"),
    ("exposure_results", "screenshot TEXT"),
    ("exposure_results", "protection TEXT"),
    ("exposure_results", "shot_sig TEXT"),
    ("exposure_results", "response TEXT"),
    ("exposure_results", "severity INTEGER"),
    ("exposure_results", "tags TEXT"),
    ("exposure_results", "search_text TEXT"),
    ("exposure_runs", "deep_status TEXT DEFAULT 'none'"),
    ("exposure_runs", "deep_total INTEGER DEFAULT 0"),
    ("exposure_runs", "deep_done INTEGER DEFAULT 0"),
    ("exposure_runs", "stage TEXT"),
    ("exposure_runs", "results_revision INTEGER DEFAULT 0"),
    ("exposure_runs", "facets_json TEXT"),
    ("exposure_runs", "surface_count INTEGER DEFAULT 0"),
    ("scans", "stage TEXT"),
    ("targets", "import_id INTEGER"),
    ("jobs", "lease_recoveries INTEGER DEFAULT 0"),
)


def _execute_baseline(store, conn) -> None:
    schema = store.SCHEMA_PG if store.PG else store.SCHEMA_SQLITE
    if store.PG:
        for statement in schema.split(";"):
            statement = statement.strip()
            if statement:
                conn.execute(statement)
        # Preserve the baseline before compatibility ALTERs: a duplicate
        # column aborts a PostgreSQL transaction and we explicitly roll it
        # back before trying the next column.
        conn.commit()
    else:
        conn.executescript(schema)
        conn.commit()
    for table, column in COMPATIBILITY_COLUMNS:
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
            conn.commit()
        except store.SchemaError:
            conn.rollback()


def _migrate_v2(store, conn) -> None:
    for statement in (
        "CREATE INDEX IF NOT EXISTS idx_targets_project_page"
        " ON targets(project_id, id)",
        "CREATE INDEX IF NOT EXISTS idx_scans_project_page"
        " ON scans(project_id, id DESC)",
        "CREATE INDEX IF NOT EXISTS idx_results_target_latest"
        " ON results(target_id, id DESC)",
        "CREATE INDEX IF NOT EXISTS idx_results_scan_page"
        " ON results(scan_id, id DESC)",
        "CREATE INDEX IF NOT EXISTS idx_exposure_project_page"
        " ON exposure_runs(project_id, id DESC)",
    ):
        conn.execute(statement)
    conn.commit()


def _add_column(store, conn, table: str, column: str) -> None:
    try:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
        conn.commit()
    except store.SchemaError:
        conn.rollback()


def _migrate_v3(store, conn) -> None:
    from ..read_models.exposure_rules import classify_exposure

    for column in ("results_revision INTEGER DEFAULT 0", "facets_json TEXT"):
        _add_column(store, conn, "exposure_runs", column)
    for column in ("severity INTEGER", "tags TEXT", "search_text TEXT"):
        _add_column(store, conn, "exposure_results", column)
    for statement in (
        "CREATE INDEX IF NOT EXISTS idx_exposure_results_run_severity"
        " ON exposure_results(run_id, severity)",
        "CREATE INDEX IF NOT EXISTS idx_exposure_results_run_surface"
        " ON exposure_results(run_id, surface)",
        "CREATE INDEX IF NOT EXISTS idx_exposure_results_target_page"
        " ON exposure_results(target_id, id DESC)",
    ):
        conn.execute(statement)
    conn.commit()

    last_id = 0
    while True:
        rows = conn.execute(
            """SELECT r.id, r.kind, r.url, r.source, r.status_code, r.title,
                      r.hint, r.alive, r.surface, r.fingerprints, r.screenshot,
                      r.protection, t.url AS target_url
               FROM exposure_results r
               LEFT JOIN targets t ON t.id=r.target_id
               WHERE r.id>? AND (r.severity IS NULL OR r.tags IS NULL
                                 OR r.search_text IS NULL)
               ORDER BY r.id LIMIT 500""",
            (last_id,),
        ).fetchall()
        if not rows:
            break
        for raw in rows:
            row = dict(raw)
            last_id = row.pop("id")
            classified = classify_exposure(row)
            conn.execute(
                "UPDATE exposure_results SET severity=?, tags=?, search_text=?"
                " WHERE id=?",
                (
                    classified["severity"],
                    classified["tags"],
                    classified["search_text"],
                    last_id,
                ),
            )
        conn.commit()


def _migrate_v4(store, conn) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scan_targets(
               scan_id INTEGER NOT NULL,
               target_id INTEGER NOT NULL,
               PRIMARY KEY(scan_id, target_id)
           )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_scan_targets_target"
        " ON scan_targets(target_id)"
    )
    active = conn.execute(
        "SELECT id, project_id, options FROM scans"
        " WHERE status IN ('queued','running')"
    ).fetchall()
    for raw in active:
        scan = dict(raw)
        try:
            options = json.loads(scan["options"] or "{}")
        except (TypeError, ValueError):
            options = {}
        if options.get("scope") == "alive":
            conn.execute(
                """INSERT INTO scan_targets(scan_id, target_id)
                   SELECT ?, t.id FROM targets t
                   LEFT JOIN results lr ON lr.id=(
                       SELECT MAX(r2.id) FROM results r2 WHERE r2.target_id=t.id
                   )
                   WHERE t.project_id=? AND lr.alive=1
                   ON CONFLICT(scan_id,target_id) DO NOTHING""",
                (scan["id"], scan["project_id"]),
            )
        else:
            conn.execute(
                "INSERT INTO scan_targets(scan_id, target_id)"
                " SELECT ?, id FROM targets WHERE project_id=?"
                " ON CONFLICT(scan_id,target_id) DO NOTHING",
                (scan["id"], scan["project_id"]),
            )
        conn.execute(
            "UPDATE scans SET total=(SELECT COUNT(*) FROM scan_targets"
            " WHERE scan_id=?) WHERE id=?",
            (scan["id"], scan["id"]),
        )
    conn.commit()


def _migrate_v5(store, conn) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS exposure_targets(
               run_id INTEGER NOT NULL,
               target_id INTEGER NOT NULL,
               completed_at TIMESTAMP,
               PRIMARY KEY(run_id, target_id)
           )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_exposure_targets_target"
        " ON exposure_targets(target_id)"
    )
    _add_column(store, conn, "exposure_targets", "completed_at TIMESTAMP")

    active = conn.execute(
        "SELECT id, project_id, options FROM exposure_runs"
        " WHERE status IN ('queued','running')"
    ).fetchall()
    for raw in active:
        run = dict(raw)
        try:
            options = json.loads(run["options"] or "{}")
        except (TypeError, ValueError):
            options = {}
        try:
            target_ids = sorted({int(value) for value in options.get("target_ids") or []})
        except (TypeError, ValueError):
            target_ids = []
        if target_ids:
            placeholders = ",".join("?" for _ in target_ids)
            conn.execute(
                "INSERT INTO exposure_targets(run_id, target_id)"
                " SELECT ?, id FROM targets WHERE project_id=?"
                f" AND id IN ({placeholders})"
                " ON CONFLICT(run_id, target_id) DO NOTHING",
                (run["id"], run["project_id"], *target_ids),
            )
        elif options.get("scope", "alive") == "alive":
            conn.execute(
                """INSERT INTO exposure_targets(run_id, target_id)
                   SELECT ?, t.id FROM targets t
                   WHERE t.project_id=? AND (
                       SELECT r.alive FROM results r WHERE r.target_id=t.id
                       ORDER BY r.id DESC LIMIT 1
                   )=1
                   ON CONFLICT(run_id, target_id) DO NOTHING""",
                (run["id"], run["project_id"]),
            )
        else:
            conn.execute(
                "INSERT INTO exposure_targets(run_id, target_id)"
                " SELECT ?, id FROM targets WHERE project_id=?"
                " ON CONFLICT(run_id, target_id) DO NOTHING",
                (run["id"], run["project_id"]),
            )
        # A pre-snapshot run only persisted the aggregate counter. Targets
        # with durable findings are the safest recoverable completion signal;
        # zero-finding targets may be re-scanned once after upgrading.
        conn.execute(
            """UPDATE exposure_targets SET completed_at=CURRENT_TIMESTAMP
               WHERE run_id=? AND completed_at IS NULL AND EXISTS (
                   SELECT 1 FROM exposure_results r
                   WHERE r.run_id=exposure_targets.run_id
                     AND r.target_id=exposure_targets.target_id
               )""",
            (run["id"],),
        )
        conn.execute(
            "UPDATE exposure_runs SET"
            " total=(SELECT COUNT(*) FROM exposure_targets WHERE run_id=?),"
            " done=(SELECT COUNT(*) FROM exposure_targets"
            "       WHERE run_id=? AND completed_at IS NOT NULL)"
            " WHERE id=?",
            (run["id"], run["id"], run["id"]),
        )
    conn.commit()


def _migrate_v6(store, conn) -> None:
    _add_column(store, conn, "exposure_runs", "surface_count INTEGER DEFAULT 0")
    conn.execute(
        """UPDATE exposure_runs SET
               found=(
                   SELECT COUNT(*) FROM exposure_results r
                   WHERE r.run_id=exposure_runs.id
               ),
               surface_count=(
                   SELECT COUNT(*) FROM exposure_results r
                   WHERE r.run_id=exposure_runs.id AND r.surface=1
               )"""
    )
    conn.commit()


def upgrade(store) -> None:
    conn = store._conn()
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations("
            "version INTEGER PRIMARY KEY, applied_at BIGINT NOT NULL)"
        )
        conn.commit()
        row = conn.execute(
            "SELECT MAX(version) AS version FROM schema_migrations"
        ).fetchone()
        current = row["version"] or 0
        if current < 1 <= LATEST_VERSION:
            _execute_baseline(store, conn)
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)"
                " ON CONFLICT(version) DO NOTHING",
                (1, int(time.time())),
            )
            conn.commit()
            current = 1
        if current < 2 <= LATEST_VERSION:
            _migrate_v2(store, conn)
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)"
                " ON CONFLICT(version) DO NOTHING",
                (2, int(time.time())),
            )
            conn.commit()
            current = 2
        if current < 3 <= LATEST_VERSION:
            try:
                _migrate_v3(store, conn)
            except Exception:
                conn.rollback()
                raise
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)"
                " ON CONFLICT(version) DO NOTHING",
                (3, int(time.time())),
            )
            conn.commit()
            current = 3
        if current < 4 <= LATEST_VERSION:
            try:
                _migrate_v4(store, conn)
            except Exception:
                conn.rollback()
                raise
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)"
                " ON CONFLICT(version) DO NOTHING",
                (4, int(time.time())),
            )
            conn.commit()
            current = 4
        if current < 5 <= LATEST_VERSION:
            try:
                _migrate_v5(store, conn)
            except Exception:
                conn.rollback()
                raise
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)"
                " ON CONFLICT(version) DO NOTHING",
                (5, int(time.time())),
            )
            conn.commit()
            current = 5
        if current < 6 <= LATEST_VERSION:
            try:
                _migrate_v6(store, conn)
            except Exception:
                conn.rollback()
                raise
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)"
                " ON CONFLICT(version) DO NOTHING",
                (6, int(time.time())),
            )
            conn.commit()
    finally:
        conn.close()
