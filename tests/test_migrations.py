from __future__ import annotations

import json
import sqlite3

from app import store


def test_new_database_records_migrations_once(tmp_path, monkeypatch):
    path = tmp_path / "fresh.db"
    monkeypatch.setattr(store, "DB_PATH", path)
    store.init()
    conn = store._conn()
    first = conn.execute(
        "SELECT version, applied_at FROM schema_migrations ORDER BY version"
    ).fetchall()
    conn.close()
    assert [row["version"] for row in first] == [1, 2, 3, 4, 5, 6]

    store.init()
    conn = store._conn()
    second = conn.execute(
        "SELECT version, applied_at FROM schema_migrations ORDER BY version"
    ).fetchall()
    conn.close()
    assert [dict(row) for row in second] == [dict(row) for row in first]


def test_existing_pre_migration_database_is_repaired_and_baselined(tmp_path, monkeypatch):
    path = tmp_path / "legacy.db"
    legacy = sqlite3.connect(path)
    legacy.executescript(
        """
        CREATE TABLE projects(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            options TEXT,
            status TEXT DEFAULT 'running',
            total INTEGER DEFAULT 0,
            alive INTEGER DEFAULT 0,
            done INTEGER DEFAULT 0,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            finished_at TIMESTAMP
        );
        """
    )
    legacy.commit()
    legacy.close()

    monkeypatch.setattr(store, "DB_PATH", path)
    store.init()
    conn = store._conn()
    scan_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()
    }
    version = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()["v"]
    conn.close()
    assert "stage" in scan_columns
    assert version == 6


def test_sqlite_uses_wal_and_waits_on_write_locks(db):
    conn = store._conn()
    journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    busy_timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
    conn.close()
    assert str(journal_mode).lower() == "wal"
    assert busy_timeout == 30000


def test_v5_backfills_active_exposure_snapshot_and_completed_targets(
    tmp_path, monkeypatch
):
    path = tmp_path / "v4.db"
    monkeypatch.setattr(store, "DB_PATH", path)
    store.init()
    project_id = store.create_project("legacy-exposure")
    store.add_targets(
        project_id,
        [
            "https://one.example.com",
            "https://two.example.com",
            "https://three.example.com",
        ],
        "test",
    )
    targets = store.list_targets(project_id)
    conn = store._conn()
    conn.execute("DROP TABLE exposure_targets")
    conn.execute("DELETE FROM schema_migrations WHERE version>=5")
    run_id = conn.execute(
        "INSERT INTO exposure_runs(project_id, options, status, total, done)"
        " VALUES(?,?, 'running', 3, 2) RETURNING id",
        (project_id, json.dumps({"scope": "all"})),
    ).fetchone()["id"]
    conn.execute(
        "INSERT INTO exposure_results(run_id, target_id, kind, url)"
        " VALUES(?,?,?,?)",
        (run_id, targets[0]["id"], "js", "https://one.example.com/app.js"),
    )
    conn.commit()
    conn.close()

    store.init()
    conn = store._conn()
    run = dict(
        conn.execute("SELECT * FROM exposure_runs WHERE id=?", (run_id,)).fetchone()
    )
    snapshot = conn.execute(
        "SELECT target_id, completed_at FROM exposure_targets"
        " WHERE run_id=? ORDER BY target_id",
        (run_id,),
    ).fetchall()
    conn.close()

    assert run["total"] == 3
    assert run["done"] == 1
    assert [row["target_id"] for row in snapshot] == [
        targets[0]["id"],
        targets[1]["id"],
        targets[2]["id"],
    ]
    assert [row["completed_at"] is not None for row in snapshot] == [
        True,
        False,
        False,
    ]


def test_v6_backfills_exposure_counters_for_fast_overview_stats(
    tmp_path, monkeypatch
):
    path = tmp_path / "v5-counters.db"
    monkeypatch.setattr(store, "DB_PATH", path)
    store.init()
    project_id = store.create_project("legacy-counters")
    store.add_targets(project_id, ["https://one.example.com"], "test")
    target = store.list_targets(project_id)[0]
    run_id = store.create_exposure_run(
        project_id, {"scope": "all"}, 1
    )
    store.save_exposure_result(run_id, target["id"], {
        "kind": "js",
        "url": "https://one.example.com/admin",
        "hint": "point:admin",
        "surface": 1,
    })
    store.save_exposure_result(run_id, target["id"], {
        "kind": "js",
        "url": "https://one.example.com/info",
        "hint": "other",
        "surface": 0,
    })
    conn = store._conn()
    conn.execute(
        "UPDATE exposure_runs SET found=0, surface_count=0 WHERE id=?", (run_id,)
    )
    conn.execute("DROP TABLE schema_migrations")
    conn.execute(
        "CREATE TABLE schema_migrations("
        "version INTEGER PRIMARY KEY, applied_at BIGINT NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)",
        [(version, 1) for version in range(1, 6)],
    )
    conn.commit()
    conn.close()

    store.init()
    run = store.get_exposure_run(run_id)
    assert run["found"] == 2
    assert run["surface_count"] == 1
    assert store.exposure_stats() == {
        "runs": 1,
        "projects": 1,
        "findings": 2,
        "surfaces": 1,
        "infos": 1,
    }
