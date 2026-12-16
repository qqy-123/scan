import json
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

from . import artifacts
from .security.passwords import hash_password
from .security.passwords import verify_password as verify_password_record
from .security.secrets import decrypt, encrypt
from .security.sessions import expiry, token_hash

DB_PATH = Path(
    os.environ.get("SCAN_DB_PATH", str(Path(__file__).resolve().parent.parent / "data.db"))
)

# DB engine: default SQLite file; set SCAN_DB_URL=postgres://user:pass@host:5432/db
# to switch to PostgreSQL (long-term multi-writer storage).
DB_URL = os.environ.get("SCAN_DB_URL", "").strip()
PG = DB_URL.startswith(("postgres://", "postgresql://", "pgsql://"))

if PG:
    import psycopg2
    import psycopg2.extras
    import psycopg2.pool

    _u = urlsplit(DB_URL)
    _PG_CFG = {
        "host": _u.hostname or "127.0.0.1",
        "port": _u.port or 5432,
        "user": unquote(_u.username or "postgres"),
        "password": unquote(_u.password or ""),
        "dbname": (_u.path or "/scan").lstrip("/") or "scan",
    }
    IntegrityError = psycopg2.IntegrityError
    SchemaError = (psycopg2.ProgrammingError, psycopg2.OperationalError)
else:
    IntegrityError = sqlite3.IntegrityError
    SchemaError = (sqlite3.OperationalError,)

_pg_pool = None
_pg_pool_lock = threading.Lock()


class _Compat:
    """sqlite3-style facade over a psycopg2 connection.

    Translates '?' placeholders to '%s', returns dict rows (RealDictCursor),
    exposes commit/rollback/close."""

    def __init__(self, conn, pool=None):
        self._conn = conn
        self._pool = pool
        self._closed = False

    def execute(self, sql: str, params=None):
        cur = self._conn.cursor()
        cur.execute(sql.replace("?", "%s"), params if params else None)
        return cur

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._pool is None:
            self._conn.close()
            return
        close_conn = False
        try:
            self._conn.rollback()
        except Exception:
            close_conn = True
        self._pool.putconn(self._conn, close=close_conn)

SCHEMA_SQLITE = """
CREATE TABLE IF NOT EXISTS projects(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS targets(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    url TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(project_id, url)
);
CREATE TABLE IF NOT EXISTS target_imports(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    source TEXT NOT NULL,
    filename TEXT,
    parsed INTEGER DEFAULT 0,
    added INTEGER DEFAULT 0,
    duplicates INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_imports_project ON target_imports(project_id);

CREATE TABLE IF NOT EXISTS scans(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    options TEXT,
    status TEXT DEFAULT 'queued',
    total INTEGER DEFAULT 0,
    alive INTEGER DEFAULT 0,
    done INTEGER DEFAULT 0,
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMP
);
CREATE TABLE IF NOT EXISTS results(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    url TEXT,
    alive INTEGER,
    status_code INTEGER,
    final_url TEXT,
    title TEXT,
    server TEXT,
    elapsed_ms INTEGER,
    fingerprints TEXT,
    screenshot TEXT,
    protection TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_results_scan ON results(scan_id);
CREATE INDEX IF NOT EXISTS idx_results_target ON results(target_id);
CREATE TABLE IF NOT EXISTS scan_targets(
    scan_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    PRIMARY KEY(scan_id, target_id)
);
CREATE INDEX IF NOT EXISTS idx_scan_targets_target ON scan_targets(target_id);

CREATE TABLE IF NOT EXISTS settings(
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS encrypted_secrets(
    name TEXT PRIMARY KEY,
    ciphertext TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    revoked_at BIGINT
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS auth_throttle(
    subject TEXT PRIMARY KEY,
    failures INTEGER NOT NULL DEFAULT 0,
    window_started BIGINT NOT NULL,
    locked_until BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS exposure_runs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    options TEXT,
    status TEXT DEFAULT 'queued',
    total INTEGER DEFAULT 0,
    done INTEGER DEFAULT 0,
    found INTEGER DEFAULT 0,
    surface_count INTEGER DEFAULT 0,
    deep_status TEXT DEFAULT 'none',
    deep_total INTEGER DEFAULT 0,
    deep_done INTEGER DEFAULT 0,
    results_revision INTEGER DEFAULT 0,
    facets_json TEXT,
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMP
);
CREATE TABLE IF NOT EXISTS exposure_results(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    target_id INTEGER,
    kind TEXT,
    url TEXT,
    source TEXT,
    status_code INTEGER,
    title TEXT,
    length INTEGER,
    hint TEXT,
    alive INTEGER,
    surface INTEGER,
    final_url TEXT,
    server TEXT,
    fingerprints TEXT,
    screenshot TEXT,
    protection TEXT,
    severity INTEGER,
    tags TEXT,
    search_text TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_exposure_run ON exposure_results(run_id);
CREATE TABLE IF NOT EXISTS exposure_targets(
    run_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    completed_at TIMESTAMP,
    PRIMARY KEY(run_id, target_id)
);
CREATE INDEX IF NOT EXISTS idx_exposure_targets_target
    ON exposure_targets(target_id);

CREATE TABLE IF NOT EXISTS jobs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    entity_id INTEGER NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 1,
    available_at BIGINT NOT NULL,
    lease_owner TEXT,
    lease_expires BIGINT,
    lease_recoveries INTEGER NOT NULL DEFAULT 0,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP,
    finished_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_jobs_claim ON jobs(status, available_at, id);
CREATE INDEX IF NOT EXISTS idx_jobs_lease ON jobs(status, lease_expires);
CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_scan
    ON scans(project_id) WHERE status IN ('queued', 'running');
CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_exposure
    ON exposure_runs(project_id) WHERE status IN ('queued', 'running');
CREATE UNIQUE INDEX IF NOT EXISTS idx_one_result_per_target
    ON results(scan_id, target_id);
"""

# PostgreSQL schema = sqlite schema with SERIAL instead of AUTOINCREMENT.
# Everything else (TEXT, TIMESTAMP DEFAULT CURRENT_TIMESTAMP, UNIQUE,
# CREATE INDEX IF NOT EXISTS, unquoted key/length) is already valid in PG.
SCHEMA_PG = SCHEMA_SQLITE.replace(
    "INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")

DEFAULT_SETTINGS = {
    "concurrency": 50,          # 目标并发（探测）
    "browser_concurrency": 4,   # 浏览器并发（抓包/截图）
    "active_probe": True,       # 扫描默认开启主动探测
    "fp_probe_budget": 80,      # 主动探测路径配额/目标（0=只评估首页响应）
    "screenshot": True,         # 扫描默认开启截图
    "fingerprint": True,        # 扫描默认开启指纹识别
    "connect_timeout": 8,       # httpx 连接超时（秒）
    "read_timeout": 15,         # httpx 读取超时（秒）
    "proxy": "",                # 代理池：每行一个 http/https/socks5/socks5h URL，留空直连
    # 网络空间测绘 API keys（可选配置，配置后暴露面扫描可勾选）
    "fofa_email": "",           # FOFA 账号邮箱
    "fofa_key": "",             # FOFA API key
    "hunter_key": "",           # 奇安信鹰图 API key
    "quake_key": "",            # 360 Quake API key
}

SECRET_SETTING_KEYS = frozenset({"fofa_key", "hunter_key", "quake_key"})
SECRET_ENV = {
    "fofa_key": "SCAN_FOFA_KEY",
    "hunter_key": "SCAN_HUNTER_KEY",
    "quake_key": "SCAN_QUAKE_KEY",
}


def _conn():
    if PG:
        pool = _get_pg_pool()
        conn = pool.getconn()
        try:
            return _Compat(conn, pool)
        except Exception:
            pool.putconn(conn, close=True)
            raise
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def _get_pg_pool():
    global _pg_pool
    if _pg_pool is None:
        with _pg_pool_lock:
            if _pg_pool is None:
                minconn = max(1, int(os.environ.get("SCAN_DB_POOL_MIN", "1")))
                maxconn = max(
                    minconn, int(os.environ.get("SCAN_DB_POOL_MAX", "20"))
                )
                cfg = dict(_PG_CFG)
                cfg["cursor_factory"] = psycopg2.extras.RealDictCursor
                _pg_pool = psycopg2.pool.ThreadedConnectionPool(
                    minconn, maxconn, **cfg
                )
    return _pg_pool


def close_pool() -> None:
    global _pg_pool
    with _pg_pool_lock:
        pool = _pg_pool
        _pg_pool = None
    if pool is not None:
        pool.closeall()


def init():
    if PG:
        # create database first: connect to the maintenance db, check catalog
        cfg = dict(_PG_CFG)
        db = cfg.pop("dbname")
        boot = psycopg2.connect(dbname="postgres", **cfg)
        boot.autocommit = True
        with boot.cursor() as c:
            c.execute("SELECT 1 FROM pg_database WHERE datname=%s", (db,))
            if not c.fetchone():
                c.execute(f'CREATE DATABASE "{db}"')
        boot.close()
    else:
        conn = _conn()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        finally:
            conn.close()
    from .db import migrations

    migrations.upgrade(sys.modules[__name__])
    _migrate_plaintext_secrets()
    _recover_pre_queue_orphans()


def _recover_pre_queue_orphans():
    """Fail rows left running by the pre-0.2 in-process task runner.

    A legitimate new run always has an active job, claimed before the domain
    row enters ``running``. This also makes a rolling upgrade safe: an API
    process starting beside an old worker cannot kill a job that has already
    entered the durable queue.
    """
    conn = _conn()
    try:
        conn.execute(
            "UPDATE scans SET status='failed', stage=NULL,"
            " finished_at=CURRENT_TIMESTAMP"
            " WHERE status='running' AND NOT EXISTS ("
            " SELECT 1 FROM jobs j WHERE j.entity_id=scans.id"
            " AND j.kind IN ('scan','reverify')"
            " AND j.status IN ('queued','running'))"
        )
        conn.execute(
            "UPDATE exposure_runs SET status='failed', stage=NULL,"
            " finished_at=CURRENT_TIMESTAMP"
            " WHERE status='running' AND NOT EXISTS ("
            " SELECT 1 FROM jobs j WHERE j.entity_id=exposure_runs.id"
            " AND j.kind='exposure' AND j.status IN ('queued','running'))"
        )
        conn.execute(
            "UPDATE exposure_runs SET deep_status='failed'"
            " WHERE deep_status='running' AND NOT EXISTS ("
            " SELECT 1 FROM jobs j WHERE j.entity_id=exposure_runs.id"
            " AND j.kind IN ('exposure','deep_scan')"
            " AND j.status IN ('queued','running'))"
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _migrate_plaintext_secrets():
    """Move legacy plaintext API keys out of the general settings table."""
    conn = _conn()
    try:
        placeholders = ",".join("?" for _ in SECRET_SETTING_KEYS)
        rows = conn.execute(
            f"SELECT key, value FROM settings WHERE key IN ({placeholders})",
            tuple(sorted(SECRET_SETTING_KEYS)),
        ).fetchall()
        if not rows:
            return
        # Decrypting requires the key even during migration. If it is absent,
        # leave the rows untouched and fail closed rather than silently serving
        # plaintext credentials as if they were protected.
        for row in rows:
            try:
                value = json.loads(row["value"])
            except (TypeError, json.JSONDecodeError):
                value = row["value"]
            if value:
                encrypted = encrypt(str(value))
                conn.execute(
                    "INSERT INTO encrypted_secrets(name, ciphertext) VALUES(?,?)"
                    " ON CONFLICT(name) DO UPDATE SET ciphertext=excluded.ciphertext",
                    (row["key"], encrypted),
                )
        conn.execute(
            f"DELETE FROM settings WHERE key IN ({placeholders})",
            tuple(sorted(SECRET_SETTING_KEYS)),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# psycopg2 has no lastrowid — PG inserts get RETURNING id appended
_INS_SUFFIX = " RETURNING id" if PG else ""


def _insert_id(cur) -> int:
    return cur.fetchone()["id"] if PG else cur.lastrowid


# ---------- projects ----------

def create_project(name: str, description: str = "") -> int:
    conn = _conn()
    cur = conn.execute(
        "INSERT INTO projects(name, description) VALUES(?,?)" + _INS_SUFFIX,
        (name, description),
    )
    pid = _insert_id(cur)
    conn.commit()
    conn.close()
    return pid


def list_projects() -> list:
    conn = _conn()
    rows = conn.execute(
        """SELECT p.*,
                  (SELECT COUNT(*) FROM targets t WHERE t.project_id = p.id) AS target_count,
                  (SELECT COUNT(*) FROM scans s WHERE s.project_id = p.id) AS scan_count,
                  COALESCE(s.alive, 0) AS alive_count,
                  COALESCE(s.dead, 0) AS dead_count
           FROM projects p
           LEFT JOIN (
               SELECT t.project_id,
                      SUM(CASE WHEN lr.alive = 1 THEN 1 ELSE 0 END) AS alive,
                      SUM(CASE WHEN lr.alive = 0 THEN 1 ELSE 0 END) AS dead
               FROM targets t
               LEFT JOIN (
                   SELECT target_id, alive FROM results r
                   WHERE r.id = (SELECT MAX(r2.id) FROM results r2
                                 WHERE r2.target_id = r.target_id)
               ) lr ON lr.target_id = t.id
               GROUP BY t.project_id
           ) s ON s.project_id = p.id
           ORDER BY p.id DESC"""
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_project(pid: int) -> dict | None:
    conn = _conn()
    row = conn.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_project(pid: int, name: str, description: str = ""):
    conn = _conn()
    conn.execute(
        "UPDATE projects SET name=?, description=? WHERE id=?",
        (name, description, pid),
    )
    conn.commit()
    conn.close()


def delete_project(pid: int):
    """Cascade: results (by scan and by target) -> scans -> targets -> project."""
    conn = _conn()
    scan_ids = [
        row["id"]
        for row in conn.execute(
            "SELECT id FROM scans WHERE project_id=?", (pid,)
        ).fetchall()
    ]
    exposure_run_ids = [
        row["id"]
        for row in conn.execute(
            "SELECT id FROM exposure_runs WHERE project_id=?", (pid,)
        ).fetchall()
    ]
    screenshots = [
        row["screenshot"]
        for row in conn.execute(
            """SELECT screenshot FROM results WHERE screenshot IS NOT NULL
                   AND (scan_id IN (SELECT id FROM scans WHERE project_id=?)
                        OR target_id IN (SELECT id FROM targets WHERE project_id=?))
               UNION
               SELECT screenshot FROM exposure_results
               WHERE screenshot IS NOT NULL
                 AND (run_id IN (SELECT id FROM exposure_runs WHERE project_id=?)
                      OR target_id IN (SELECT id FROM targets WHERE project_id=?))""",
            (pid, pid, pid, pid),
        ).fetchall()
    ]
    conn.execute(
        """UPDATE jobs SET status='cancelled', cancel_requested=1,
               finished_at=CURRENT_TIMESTAMP
           WHERE status IN ('queued','running') AND (
               (kind IN ('scan','reverify') AND entity_id IN
                   (SELECT id FROM scans WHERE project_id=?))
               OR (kind IN ('exposure','deep_scan') AND entity_id IN
                   (SELECT id FROM exposure_runs WHERE project_id=?))
           )""",
        (pid, pid),
    )
    conn.execute(
        """DELETE FROM results WHERE scan_id IN
               (SELECT id FROM scans WHERE project_id=?)
           OR target_id IN (SELECT id FROM targets WHERE project_id=?)""",
        (pid, pid),
    )
    conn.execute(
        """DELETE FROM scan_targets WHERE scan_id IN
               (SELECT id FROM scans WHERE project_id=?)
           OR target_id IN (SELECT id FROM targets WHERE project_id=?)""",
        (pid, pid),
    )
    conn.execute(
        """DELETE FROM exposure_targets WHERE run_id IN
               (SELECT id FROM exposure_runs WHERE project_id=?)
           OR target_id IN (SELECT id FROM targets WHERE project_id=?)""",
        (pid, pid),
    )
    conn.execute("DELETE FROM scans WHERE project_id=?", (pid,))
    conn.execute("DELETE FROM targets WHERE project_id=?", (pid,))
    conn.execute("DELETE FROM target_imports WHERE project_id=?", (pid,))
    conn.execute("DELETE FROM projects WHERE id=?", (pid,))
    conn.commit()
    conn.close()
    artifacts.delete_screenshots(screenshots)
    for scan_id in scan_ids:
        artifacts.cleanup_screenshots_with_prefix(f"{scan_id}_")
    for run_id in exposure_run_ids:
        artifacts.cleanup_screenshots_with_prefix(f"exp{run_id}_")


# ---------- targets ----------

def add_targets(project_id: int, urls: list[str],
                source: str = "text", filename=None) -> dict:
    """Insert targets tagged with the import batch that brought them in.

    Duplicates keep their original import_id; a duplicate with no recorded
    source (pre-feature rows) gets backfilled from this import."""
    conn = _conn()
    cur = conn.execute(
        "INSERT INTO target_imports(project_id, source, filename, parsed)"
        " VALUES(?,?,?,?)" + _INS_SUFFIX,
        (project_id, source, filename, len(urls)),
    )
    import_id = _insert_id(cur)
    added, dup = 0, 0
    if PG:
        # ON CONFLICT keeps a duplicate from aborting the whole transaction
        # (a bare IntegrityError would poison every INSERT after it).
        for u in urls:
            cur = conn.execute(
                "INSERT INTO targets(project_id, url, import_id) VALUES(?,?,?)"
                " ON CONFLICT DO NOTHING",
                (project_id, u, import_id),
            )
            added += cur.rowcount
            dup += 1 - cur.rowcount
            if not cur.rowcount:
                conn.execute(
                    "UPDATE targets SET import_id=? WHERE project_id=? AND url=?"
                    " AND import_id IS NULL",
                    (import_id, project_id, u),
                )
    else:
        for u in urls:
            try:
                conn.execute(
                    "INSERT INTO targets(project_id, url, import_id) VALUES(?,?,?)",
                    (project_id, u, import_id),
                )
                added += 1
            except IntegrityError:
                dup += 1
                conn.execute(
                    "UPDATE targets SET import_id=? WHERE project_id=? AND url=?"
                    " AND import_id IS NULL",
                    (import_id, project_id, u),
                )
    conn.execute(
        "UPDATE target_imports SET added=?, duplicates=? WHERE id=?",
        (added, dup, import_id),
    )
    conn.commit()
    conn.close()
    return {"added": added, "duplicates": dup}


def delete_targets(ids: list[int]) -> int:
    if not ids:
        return 0
    conn = _conn()
    ph = ",".join("?" for _ in ids)
    conn.execute(f"DELETE FROM scan_targets WHERE target_id IN ({ph})", list(ids))
    conn.execute(
        f"DELETE FROM exposure_targets WHERE target_id IN ({ph})", list(ids)
    )
    _sync_active_snapshot_progress(conn)
    cur = conn.execute(f"DELETE FROM targets WHERE id IN ({ph})", list(ids))
    n = cur.rowcount
    conn.commit()
    conn.close()
    return n


def list_targets(project_id: int) -> list:
    conn = _conn()
    rows = conn.execute(
        "SELECT t.*, i.source AS import_source, i.filename AS import_filename,"
        " i.created_at AS imported_at"
        " FROM targets t LEFT JOIN target_imports i ON i.id = t.import_id"
        " WHERE t.project_id=? ORDER BY t.id",
        (project_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def targets_by_ids(project_id: int, ids: list) -> list:
    """Selected targets for per-target scans/exposure runs."""
    ids = [int(i) for i in (ids or [])]
    if not ids:
        return []
    conn = _conn()
    ph = ",".join("?" * len(ids))
    rows = conn.execute(
        f"SELECT * FROM targets WHERE project_id=? AND id IN ({ph})"
        " ORDER BY id",
        (project_id, *ids),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_target(target_id: int, url: str) -> dict:
    """Change a target's URL. Past results keep their own url snapshot."""
    conn = _conn()
    t = conn.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone()
    if not t:
        conn.close()
        return {"ok": False, "error": "not found"}
    dup = conn.execute(
        "SELECT id FROM targets WHERE project_id=? AND url=? AND id!=?",
        (t["project_id"], url, target_id),
    ).fetchone()
    if dup:
        conn.close()
        return {"ok": False, "error": "duplicate"}
    conn.execute("UPDATE targets SET url=? WHERE id=?", (url, target_id))
    conn.commit()
    conn.close()
    return {"ok": True}


def delete_target(target_id: int):
    conn = _conn()
    conn.execute("DELETE FROM scan_targets WHERE target_id=?", (target_id,))
    conn.execute("DELETE FROM exposure_targets WHERE target_id=?", (target_id,))
    _sync_active_snapshot_progress(conn)
    conn.execute("DELETE FROM targets WHERE id=?", (target_id,))
    conn.commit()
    conn.close()


def _sync_active_snapshot_progress(conn):
    """Keep active run counters aligned after a target leaves its snapshot."""
    conn.execute(
        """UPDATE scans SET
               total=(SELECT COUNT(*) FROM scan_targets st
                      WHERE st.scan_id=scans.id),
               done=(SELECT COUNT(*) FROM results r
                     JOIN scan_targets st ON st.scan_id=r.scan_id
                                         AND st.target_id=r.target_id
                     WHERE r.scan_id=scans.id),
               alive=(SELECT COUNT(*) FROM results r
                      JOIN scan_targets st ON st.scan_id=r.scan_id
                                          AND st.target_id=r.target_id
                      WHERE r.scan_id=scans.id AND r.alive=1)
           WHERE status IN ('queued','running')"""
    )
    conn.execute(
        """UPDATE exposure_runs SET
               total=(SELECT COUNT(*) FROM exposure_targets et
                      WHERE et.run_id=exposure_runs.id),
               done=(SELECT COUNT(*) FROM exposure_targets et
                     WHERE et.run_id=exposure_runs.id
                       AND et.completed_at IS NOT NULL)
           WHERE status IN ('queued','running')"""
    )


def list_imports(project_id: int) -> list:
    conn = _conn()
    rows = conn.execute(
        "SELECT * FROM target_imports WHERE project_id=? ORDER BY id DESC",
        (project_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ---------- settings ----------

# upsert syntax is identical in SQLite and PostgreSQL
_SET_SQL = (
    "INSERT INTO settings(key, value) VALUES(?,?) "
    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
)


def get_settings() -> dict:
    conn = _conn()
    try:
        rows = conn.execute(
            "SELECT key, value FROM settings WHERE key NOT IN (?,?,?)",
            tuple(sorted(SECRET_SETTING_KEYS)),
        ).fetchall()
        secrets = conn.execute(
            "SELECT name, ciphertext FROM encrypted_secrets"
        ).fetchall()
    finally:
        conn.close()
    out = dict(DEFAULT_SETTINGS)
    for r in rows:
        if r["key"] in DEFAULT_SETTINGS:
            try:
                out[r["key"]] = json.loads(r["value"])
            except Exception:
                pass
    for row in secrets:
        if row["name"] in SECRET_SETTING_KEYS:
            out[row["name"]] = decrypt(row["ciphertext"])
    for setting, env_name in SECRET_ENV.items():
        override = os.environ.get(env_name)
        if override is not None:
            out[setting] = override
    return out


def set_settings(values: dict):
    conn = _conn()
    try:
        for k, v in values.items():
            if k not in DEFAULT_SETTINGS:
                continue
            if k in SECRET_SETTING_KEYS:
                conn.execute(
                    "INSERT INTO encrypted_secrets(name, ciphertext) VALUES(?,?)"
                    " ON CONFLICT(name) DO UPDATE SET ciphertext=excluded.ciphertext",
                    (k, encrypt(str(v))),
                )
            else:
                conn.execute(_SET_SQL, (k, json.dumps(v)))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ---------- auth (平台登录密码) ----------


def _kv_get(key: str) -> str | None:
    conn = _conn()
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else None


def _kv_set(key: str, value: str):
    conn = _conn()
    conn.execute(_SET_SQL, (key, value))
    conn.commit()
    conn.close()


def password_hash() -> str:
    """Return the administrator password record.

    There is deliberately no source-code fallback password. A new installation
    must supply SCAN_INITIAL_ADMIN_PASSWORD (at least 12 characters).
    """
    rec = _kv_get("password")
    if not rec:
        initial = os.environ.get("SCAN_INITIAL_ADMIN_PASSWORD", "")
        if len(initial) < 12:
            raise RuntimeError(
                "No administrator password is configured. Set "
                "SCAN_INITIAL_ADMIN_PASSWORD to at least 12 characters."
            )
        set_password(initial)
        rec = _kv_get("password")
    assert rec is not None
    return rec


def verify_password(password: str) -> bool:
    rec = _kv_get("password")
    if not rec:
        return False
    valid, needs_rehash = verify_password_record(rec, password or "")
    if needs_rehash:
        _kv_set("password", hash_password(password))
        revoke_all_sessions()
    return valid


def set_password(password: str):
    _kv_set("password", hash_password(password))
    revoke_all_sessions()


def create_session(ttl_seconds: int, raw_token: str) -> str:
    now = int(time.time())
    digest = token_hash(raw_token)
    conn = _conn()
    try:
        conn.execute("DELETE FROM sessions WHERE expires_at<=? OR revoked_at IS NOT NULL", (now,))
        conn.execute(
            "INSERT INTO sessions(token_hash, created_at, expires_at, last_seen_at)"
            " VALUES(?,?,?,?)",
            (digest, now, expiry(ttl_seconds), now),
        )
        conn.commit()
    finally:
        conn.close()
    return digest


def validate_session(raw_token: str) -> str | None:
    if not raw_token or len(raw_token) > 256:
        return None
    digest = token_hash(raw_token)
    now = int(time.time())
    conn = _conn()
    try:
        row = conn.execute(
            "SELECT id, last_seen_at FROM sessions WHERE token_hash=? AND expires_at>?"
            " AND revoked_at IS NULL",
            (digest, now),
        ).fetchone()
        if not row:
            return None
        if now - row["last_seen_at"] >= 60:
            conn.execute("UPDATE sessions SET last_seen_at=? WHERE id=?", (now, row["id"]))
            conn.commit()
        return digest
    finally:
        conn.close()


def revoke_session(raw_token: str) -> None:
    if not raw_token:
        return
    conn = _conn()
    try:
        conn.execute(
            "UPDATE sessions SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",
            (int(time.time()), token_hash(raw_token)),
        )
        conn.commit()
    finally:
        conn.close()


def revoke_all_sessions() -> None:
    conn = _conn()
    try:
        conn.execute(
            "UPDATE sessions SET revoked_at=? WHERE revoked_at IS NULL",
            (int(time.time()),),
        )
        conn.commit()
    finally:
        conn.close()


def login_retry_after(subject: str = "admin") -> int:
    now = int(time.time())
    conn = _conn()
    try:
        row = conn.execute(
            "SELECT failures, window_started, locked_until FROM auth_throttle"
            " WHERE subject=?",
            (subject,),
        ).fetchone()
        if not row:
            return 0
        window_expired = now - row["window_started"] >= 15 * 60
        if window_expired and row["locked_until"] <= now:
            conn.execute("DELETE FROM auth_throttle WHERE subject=?", (subject,))
            conn.commit()
            return 0
        return max(0, row["locked_until"] - now)
    finally:
        conn.close()


def record_login_failure(subject: str = "admin") -> int:
    now = int(time.time())
    conn = _conn()
    try:
        row = conn.execute(
            "SELECT failures, window_started, locked_until FROM auth_throttle"
            " WHERE subject=?",
            (subject,),
        ).fetchone()
        if not row or now - row["window_started"] >= 15 * 60:
            failures, window_started, locked_until = 1, now, 0
        else:
            failures = row["failures"] + 1
            window_started = row["window_started"]
            locked_until = row["locked_until"]
        if failures >= 5:
            # The failure window itself caps a lock at 15 minutes.
            locked_until = now + min(15 * 60, 60 * (2 ** (failures - 5)))
        conn.execute(
            "INSERT INTO auth_throttle(subject, failures, window_started, locked_until)"
            " VALUES(?,?,?,?) ON CONFLICT(subject) DO UPDATE SET"
            " failures=excluded.failures, window_started=excluded.window_started,"
            " locked_until=excluded.locked_until",
            (subject, failures, window_started, locked_until),
        )
        conn.commit()
        return max(0, locked_until - now)
    finally:
        conn.close()


def clear_login_failures(subject: str = "admin") -> None:
    conn = _conn()
    try:
        conn.execute("DELETE FROM auth_throttle WHERE subject=?", (subject,))
        conn.commit()
    finally:
        conn.close()


# ---------- exposure runs (暴露面) ----------

def create_exposure_run(
    project_id: int, options: dict, total: int | None = None
) -> int | None:
    """Create a run and freeze its target set in the same transaction.

    ``total`` is accepted for older callers but the persisted snapshot is the
    source of truth. Keeping selection inside this transaction means a target
    imported or removed after submission cannot silently change the run.
    """
    from .jobs import repository as jobs

    conn = _conn()
    try:
        cur = conn.execute(
            "INSERT INTO exposure_runs(project_id, options, total, status, stage)"
            " VALUES(?,?,?,'queued','queued')" + _INS_SUFFIX,
            (project_id, json.dumps(options), 0),
        )
        rid = _insert_id(cur)
        target_ids = [int(i) for i in (options.get("target_ids") or [])]
        if target_ids:
            placeholders = ",".join("?" for _ in target_ids)
            conn.execute(
                "INSERT INTO exposure_targets(run_id, target_id)"
                " SELECT ?, id FROM targets WHERE project_id=?"
                f" AND id IN ({placeholders})"
                " ON CONFLICT(run_id, target_id) DO NOTHING",
                (rid, project_id, *target_ids),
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
                (rid, project_id),
            )
        else:
            conn.execute(
                "INSERT INTO exposure_targets(run_id, target_id)"
                " SELECT ?, id FROM targets WHERE project_id=?"
                " ON CONFLICT(run_id, target_id) DO NOTHING",
                (rid, project_id),
            )
        snapshot_total = conn.execute(
            "SELECT COUNT(*) AS n FROM exposure_targets WHERE run_id=?", (rid,)
        ).fetchone()["n"]
        if not snapshot_total:
            conn.rollback()
            return None
        conn.execute(
            "UPDATE exposure_runs SET total=? WHERE id=?", (snapshot_total, rid)
        )
        jobs.enqueue(
            conn,
            kind="exposure",
            entity_id=rid,
            idempotency_key=f"exposure:{rid}:initial",
            max_attempts=3,
        )
        conn.commit()
        return rid
    except IntegrityError:
        conn.rollback()
        return None
    finally:
        conn.close()


def queue_exposure_deep(
    rid: int, payload: dict, idempotency_key: str
) -> int | None:
    from .jobs import repository as jobs

    conn = _conn()
    try:
        cur = conn.execute(
            "UPDATE exposure_runs SET deep_status='queued', stage='queued'"
            " WHERE id=? AND status='done'"
            " AND deep_status!='running' AND deep_status!='queued'",
            (rid,),
        )
        if cur.rowcount != 1:
            conn.rollback()
            return None
        job_id = jobs.enqueue(
            conn,
            kind="deep_scan",
            entity_id=rid,
            idempotency_key=idempotency_key,
            payload=payload,
            max_attempts=1,
        )
        conn.commit()
        return job_id
    except IntegrityError:
        conn.rollback()
        return None
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_exposure_run(rid: int) -> dict | None:
    conn = _conn()
    row = conn.execute("SELECT * FROM exposure_runs WHERE id=?", (rid,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_exposure_runs(project_id: int | None = None) -> list:
    conn = _conn()
    q = """SELECT e.*, p.name AS project_name
           FROM exposure_runs e JOIN projects p ON p.id=e.project_id"""
    if project_id:
        rows = conn.execute(q + " WHERE e.project_id=? ORDER BY e.id DESC",
                            (project_id,)).fetchall()
    else:
        rows = conn.execute(q + " ORDER BY e.id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def running_exposure(project_id: int) -> dict | None:
    conn = _conn()
    row = conn.execute(
        "SELECT * FROM exposure_runs WHERE project_id=?"
        " AND status IN ('queued','running') ORDER BY id DESC LIMIT 1",
        (project_id,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def pending_exposure_targets(
    run_id: int, *, after_id: int = 0, limit: int = 200
) -> list[dict]:
    """Snapshot targets whose per-target work has not completed yet."""
    limit = max(1, min(int(limit), 2000))
    conn = _conn()
    rows = conn.execute(
        """SELECT t.* FROM exposure_targets et
           JOIN targets t ON t.id=et.target_id
           WHERE et.run_id=? AND et.completed_at IS NULL AND et.target_id>?
           ORDER BY et.target_id LIMIT ?""",
        (run_id, after_id, limit),
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def complete_exposure_target(run_id: int, target_id: int) -> bool:
    """Mark one snapshot target complete and advance ``done`` exactly once."""
    conn = _conn()
    try:
        cur = conn.execute(
            "UPDATE exposure_targets SET completed_at=CURRENT_TIMESTAMP"
            " WHERE run_id=? AND target_id=? AND completed_at IS NULL",
            (run_id, target_id),
        )
        if cur.rowcount == 1:
            conn.execute(
                "UPDATE exposure_runs SET done=COALESCE(done,0)+1 WHERE id=?",
                (run_id,),
            )
        conn.commit()
        return cur.rowcount == 1
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def save_exposure_result(run_id: int, target_id: int, r: dict):
    from .read_models.exposure_rules import classify_exposure

    conn = _conn()
    values = (
        r.get("kind"),
        _txt(r.get("url")),
        _txt(r.get("source")),
        r.get("status_code"),
        _txt(r.get("title")),
        r.get("length"),
        _txt(r.get("hint")),
        r.get("surface"),
    )
    hint = _txt(r.get("hint"))
    hint_sql = "hint IS NULL" if hint is None else "hint=?"
    hint_params = () if hint is None else (hint,)
    existing = conn.execute(
        "SELECT * FROM exposure_results WHERE run_id=? AND target_id=?"
        f" AND kind=? AND url=? AND {hint_sql}",
        (run_id, target_id, r.get("kind"), _txt(r.get("url")), *hint_params),
    ).fetchone()
    target = conn.execute(
        "SELECT url FROM targets WHERE id=?", (target_id,)
    ).fetchone()
    classified_row = dict(existing) if existing else dict(r)
    classified_row.update(
        kind=r.get("kind"),
        url=_txt(r.get("url")),
        source=_txt(r.get("source")),
        status_code=r.get("status_code"),
        title=_txt(r.get("title")),
        length=r.get("length"),
        hint=hint,
        surface=r.get("surface"),
        target_url=target["url"] if target else None,
    )
    classified = classify_exposure(classified_row)
    if existing:
        conn.execute(
            """UPDATE exposure_results SET source=?, status_code=?, title=?,
                   length=?, surface=?, severity=?, tags=?, search_text=?
               WHERE id=?""",
            (
                values[2],
                values[3],
                values[4],
                values[5],
                values[7],
                classified["severity"],
                classified["tags"],
                classified["search_text"],
                existing["id"],
            ),
        )
    else:
        conn.execute(
            """INSERT INTO exposure_results(run_id, target_id, kind, url, source,
                   status_code, title, length, hint, surface,
                   severity, tags, search_text)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                run_id,
                target_id,
                *values,
                classified["severity"],
                classified["tags"],
                classified["search_text"],
            ),
        )
    conn.execute(
        "UPDATE exposure_runs SET found="
        "(SELECT COUNT(*) FROM exposure_results WHERE run_id=?),"
        " surface_count=("
        "SELECT COUNT(*) FROM exposure_results"
        " WHERE run_id=? AND surface=1),"
        " results_revision=COALESCE(results_revision,0)+1, facets_json=NULL"
        " WHERE id=?",
        (run_id, run_id, run_id),
    )
    conn.commit()
    conn.close()


def bump_exposure_done(run_id: int):
    conn = _conn()
    conn.execute("UPDATE exposure_runs SET done=done+1 WHERE id=?", (run_id,))
    conn.commit()
    conn.close()


def set_exposure_stage(run_id: int, stage: str | None):
    """Coarse progress hint shown next to done/total — single-target runs
    otherwise sit at 0/1 for minutes with no visible activity."""
    conn = _conn()
    conn.execute("UPDATE exposure_runs SET stage=? WHERE id=?", (stage, run_id))
    conn.commit()
    conn.close()


def set_exposure_status(run_id: int, status: str, stage: str | None = None):
    conn = _conn()
    conn.execute(
        "UPDATE exposure_runs SET status=?, stage=?,"
        " finished_at=CASE WHEN ? IN ('queued','running') THEN NULL"
        " ELSE COALESCE(finished_at, CURRENT_TIMESTAMP) END"
        " WHERE id=?",
        (status, stage, status, run_id),
    )
    conn.commit()
    conn.close()


def finish_exposure(run_id: int):
    conn = _conn()
    conn.execute(
        "UPDATE exposure_runs SET status='done', stage=NULL,"
        " finished_at=CURRENT_TIMESTAMP WHERE id=?",
        (run_id,),
    )
    conn.commit()
    conn.close()


def fail_exposure(run_id: int):
    conn = _conn()
    conn.execute(
        "UPDATE exposure_runs SET status='failed', stage=NULL,"
        " finished_at=CURRENT_TIMESTAMP WHERE id=?",
        (run_id,),
    )
    conn.commit()
    conn.close()


def list_exposure_results(run_id: int) -> list:
    conn = _conn()
    rows = conn.execute(
        """SELECT r.id, r.run_id, r.target_id, r.kind, r.url, r.source,
                  r.status_code, r.title, r.length, r.hint, r.alive,
                  r.surface, r.final_url, r.server, r.fingerprints,
                  r.screenshot, r.protection, r.shot_sig, r.created_at,
                  (r.response IS NOT NULL AND r.response != '')
                      AS has_response,
                  t.url AS target_url
           FROM exposure_results r
           LEFT JOIN targets t ON t.id=r.target_id
           WHERE r.run_id=? ORDER BY r.kind, r.hint, r.url""",
        (run_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def iter_exposure_results(run_id: int, *, batch_size: int = 1000):
    """Yield export rows in bounded batches while holding one DB cursor."""
    batch_size = max(1, min(int(batch_size), 5000))
    conn = _conn()
    try:
        last_id = 0
        while True:
            rows = conn.execute(
                """SELECT r.id, r.run_id, r.target_id, r.kind, r.url, r.source,
                          r.status_code, r.title, r.length, r.hint, r.alive,
                          r.surface, r.final_url, r.server, r.fingerprints,
                          r.screenshot, r.protection, r.shot_sig, r.created_at,
                          t.url AS target_url
                   FROM exposure_results r
                   LEFT JOIN targets t ON t.id=r.target_id
                   WHERE r.run_id=? AND r.id>?
                   ORDER BY r.id LIMIT ?""",
                (run_id, last_id, batch_size),
            ).fetchall()
            if not rows:
                break
            for raw in rows:
                row = dict(raw)
                last_id = row["id"]
                yield row
    finally:
        conn.close()


def list_target_exposure(target_id: int) -> dict:
    """All exposure findings attributed to one target (across runs) +
    the runs that explicitly targeted it."""
    conn = _conn()
    rows = conn.execute(
        """SELECT r.id, r.run_id, r.kind, r.url, r.source, r.status_code,
                  r.title, r.length, r.hint, r.alive, r.surface,
                  r.final_url, r.server, r.fingerprints, r.screenshot,
                  r.protection, r.shot_sig, r.created_at,
                  (r.response IS NOT NULL AND r.response != '') AS has_response,
                  e.started_at AS run_started, e.finished_at AS run_finished
           FROM exposure_results r
           JOIN exposure_runs e ON e.id = r.run_id
           WHERE r.target_id=? ORDER BY r.id DESC""",
        (target_id,),
    ).fetchall()
    runs = conn.execute(
        """SELECT id, status, options, started_at, finished_at
           FROM exposure_runs
           WHERE project_id=(SELECT project_id FROM targets WHERE id=?)
           ORDER BY id DESC""",
        (target_id,),
    ).fetchall()
    conn.close()
    targeted = []
    for r in runs:
        opts = json.loads(r["options"] or "{}")
        if target_id in (opts.get("target_ids") or []):
            targeted.append({
                "id": r["id"], "status": r["status"],
                "started_at": r["started_at"], "finished_at": r["finished_at"],
            })
    return {"results": [dict(r) for r in rows], "runs": targeted}


def exposure_row_response(row_id: int) -> dict | None:
    conn = _conn()
    r = conn.execute(
        "SELECT url, response, fingerprints FROM exposure_results WHERE id=?",
        (row_id,),
    ).fetchone()
    conn.close()
    return dict(r) if r else None


def delete_exposure_run(rid: int):
    conn = _conn()
    screenshots = [
        row["screenshot"]
        for row in conn.execute(
            "SELECT DISTINCT screenshot FROM exposure_results"
            " WHERE run_id=? AND screenshot IS NOT NULL",
            (rid,),
        ).fetchall()
    ]
    conn.execute(
        "UPDATE jobs SET status='cancelled', cancel_requested=1,"
        " finished_at=CURRENT_TIMESTAMP"
        " WHERE entity_id=? AND kind IN ('exposure','deep_scan')"
        " AND status IN ('queued','running')",
        (rid,),
    )
    conn.execute("DELETE FROM exposure_targets WHERE run_id=?", (rid,))
    conn.execute("DELETE FROM exposure_results WHERE run_id=?", (rid,))
    conn.execute("DELETE FROM exposure_runs WHERE id=?", (rid,))
    conn.commit()
    conn.close()
    artifacts.delete_screenshots(screenshots)
    artifacts.cleanup_screenshots_with_prefix(f"exp{rid}_")


def exposure_stats() -> dict:
    """Aggregate counters for the exposure overview strip."""
    conn = _conn()
    try:
        row = conn.execute(
            """SELECT COUNT(*) AS runs,
                      COUNT(DISTINCT project_id) AS projects,
                      COALESCE(SUM(found),0) AS findings,
                      COALESCE(SUM(surface_count),0) AS surfaces
               FROM exposure_runs"""
        ).fetchone()
        d = {key: int(row[key] or 0) for key in (
            "runs", "projects", "findings", "surfaces"
        )}
        d["infos"] = d["findings"] - d["surfaces"]
        return d
    finally:
        conn.close()


# ---------- exposure deep scan (攻击面深扫: 指纹+截图) ----------

def exposure_deep_start(rid: int, total: int):
    conn = _conn()
    conn.execute(
        "UPDATE exposure_runs SET deep_status='running', deep_total=?, deep_done=0 WHERE id=?",
        (total, rid),
    )
    conn.commit()
    conn.close()


def set_exposure_deep_status(rid: int, status: str):
    conn = _conn()
    conn.execute("UPDATE exposure_runs SET deep_status=? WHERE id=?", (status, rid))
    conn.commit()
    conn.close()


def bump_exposure_deep(rid: int):
    conn = _conn()
    conn.execute("UPDATE exposure_runs SET deep_done=deep_done+1 WHERE id=?", (rid,))
    conn.commit()
    conn.close()


def finish_exposure_deep(rid: int):
    conn = _conn()
    conn.execute(
        "UPDATE exposure_runs SET deep_status='done', stage=NULL WHERE id=?",
        (rid,))
    conn.commit()
    screenshots = [
        row["screenshot"]
        for row in conn.execute(
            "SELECT DISTINCT screenshot FROM exposure_results"
            " WHERE run_id=? AND screenshot IS NOT NULL",
            (rid,),
        ).fetchall()
    ]
    conn.close()
    artifacts.cleanup_screenshots_with_prefix(f"exp{rid}_", keep=screenshots)


def fail_exposure_deep(rid: int):
    conn = _conn()
    conn.execute(
        "UPDATE exposure_runs SET deep_status='failed', stage=NULL WHERE id=?",
        (rid,))
    conn.commit()
    screenshots = [
        row["screenshot"]
        for row in conn.execute(
            "SELECT DISTINCT screenshot FROM exposure_results"
            " WHERE run_id=? AND screenshot IS NOT NULL",
            (rid,),
        ).fetchall()
    ]
    conn.close()
    artifacts.cleanup_screenshots_with_prefix(f"exp{rid}_", keep=screenshots)


def _txt(v):
    """Postgres refuses NUL bytes in string literals — strip them."""
    if isinstance(v, str) and "\x00" in v:
        return v.replace("\x00", "")
    return v


def update_exposure_deep_result(rid: int, url: str, fields: dict):
    """Fill probe/fingerprint/screenshot columns on every row of `url`."""
    from .read_models.exposure_rules import classify_exposure

    conn = _conn()
    conn.execute(
        """UPDATE exposure_results SET status_code=?, alive=?,
               surface=COALESCE(?, surface),
               final_url=?, server=?, fingerprints=?, screenshot=?, protection=?,
               shot_sig=?, response=COALESCE(?, response),
               title=COALESCE(?, title),
               hint=CASE WHEN ? IS NOT NULL AND (hint IS NULL OR hint='other')
                         THEN ? ELSE hint END
           WHERE run_id=? AND url=?""",
        (fields.get("status_code"), fields.get("alive"), fields.get("surface"),
         _txt(fields.get("final_url")), _txt(fields.get("server")),
         _txt(fields.get("fingerprints")), fields.get("screenshot"),
         _txt(fields.get("protection")), fields.get("shot_sig"),
         _txt(fields.get("response")), _txt(fields.get("title")),
         _txt(fields.get("hint")), _txt(fields.get("hint")),
         rid, url),
    )
    sample = conn.execute(
        """SELECT r.*, t.url AS target_url
           FROM exposure_results r
           LEFT JOIN targets t ON t.id=r.target_id
           WHERE r.run_id=? AND r.url=? LIMIT 1""",
        (rid, url),
    ).fetchone()
    if sample:
        classified = classify_exposure(dict(sample))
        conn.execute(
            "UPDATE exposure_results SET severity=?, tags=?, search_text=?"
            " WHERE run_id=? AND url=?",
            (
                classified["severity"],
                classified["tags"],
                classified["search_text"],
                rid,
                url,
            ),
        )
    conn.execute(
        "UPDATE exposure_runs SET surface_count=("
        "SELECT COUNT(*) FROM exposure_results"
        " WHERE run_id=? AND surface=1),"
        " results_revision=COALESCE(results_revision,0)+1,"
        " facets_json=NULL WHERE id=?",
        (rid, rid),
    )
    conn.commit()
    conn.close()


def alive_targets(project_id: int) -> list:
    """Targets whose latest scan result was alive — used for 二次扫描."""
    conn = _conn()
    rows = conn.execute(
        """SELECT t.* FROM targets t
           WHERE t.project_id=? AND (
               SELECT r.alive FROM results r WHERE r.target_id=t.id
               ORDER BY r.id DESC LIMIT 1
           )=1""",
        (project_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def count_targets(project_id: int, *, alive_only: bool = False) -> int:
    conn = _conn()
    if alive_only:
        row = conn.execute(
            """SELECT COUNT(*) AS n FROM targets t
               WHERE t.project_id=? AND (
                   SELECT r.alive FROM results r WHERE r.target_id=t.id
                   ORDER BY r.id DESC LIMIT 1
               )=1""",
            (project_id,),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM targets WHERE project_id=?", (project_id,)
        ).fetchone()
    conn.close()
    return int(row["n"] or 0)


def count_targets_by_ids(project_id: int, ids: list[int]) -> int:
    unique_ids = sorted({int(i) for i in (ids or [])})
    if not unique_ids:
        return 0
    conn = _conn()
    placeholders = ",".join("?" for _ in unique_ids)
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM targets"
        f" WHERE project_id=? AND id IN ({placeholders})",
        (project_id, *unique_ids),
    ).fetchone()
    conn.close()
    return int(row["n"] or 0)


# ---------- scans ----------

def create_scan(
    project_id: int, kind: str, options: dict, total: int | None = None
) -> int | None:
    from .jobs import repository as jobs

    conn = _conn()
    try:
        cur = conn.execute(
            "INSERT INTO scans(project_id, kind, options, total, status, stage)"
            " VALUES(?,?,?,0,'queued','queued')" + _INS_SUFFIX,
            (project_id, kind, json.dumps(options)),
        )
        sid = _insert_id(cur)
        if options.get("scope") == "alive":
            conn.execute(
                """INSERT INTO scan_targets(scan_id, target_id)
                   SELECT ?, t.id FROM targets t
                   LEFT JOIN results lr ON lr.id=(
                       SELECT MAX(r2.id) FROM results r2 WHERE r2.target_id=t.id
                   )
                   WHERE t.project_id=? AND lr.alive=1""",
                (sid, project_id),
            )
        else:
            conn.execute(
                "INSERT INTO scan_targets(scan_id, target_id)"
                " SELECT ?, id FROM targets WHERE project_id=?",
                (sid, project_id),
            )
        snapshot_total = conn.execute(
            "SELECT COUNT(*) AS n FROM scan_targets WHERE scan_id=?", (sid,)
        ).fetchone()["n"]
        if not snapshot_total:
            conn.rollback()
            return None
        conn.execute("UPDATE scans SET total=? WHERE id=?", (snapshot_total, sid))
        jobs.enqueue(
            conn,
            kind="scan",
            entity_id=sid,
            idempotency_key=f"scan:{sid}:initial",
            # Scan results are upserted by (scan_id,target_id), so a restarted
            # worker can replay the run without duplicating rows.
            max_attempts=3,
        )
        conn.commit()
        return sid
    except IntegrityError:
        conn.rollback()
        return None
    finally:
        conn.close()


def queue_reverify_scan(scan_id: int, idempotency_key: str) -> int | None:
    from .jobs import repository as jobs

    conn = _conn()
    try:
        cur = conn.execute(
            "UPDATE scans SET status='queued', stage='queued'"
            " WHERE id=? AND status NOT IN ('queued','running')",
            (scan_id,),
        )
        if cur.rowcount != 1:
            conn.rollback()
            return None
        job_id = jobs.enqueue(
            conn,
            kind="reverify",
            entity_id=scan_id,
            idempotency_key=idempotency_key,
            max_attempts=3,
        )
        conn.commit()
        return job_id
    except IntegrityError:
        conn.rollback()
        return None
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def finish_scan(scan_id: int, alive: int):
    conn = _conn()
    conn.execute(
        "UPDATE scans SET status='done', stage=NULL, alive=?,"
        " finished_at=CURRENT_TIMESTAMP WHERE id=?",
        (alive, scan_id),
    )
    conn.commit()
    screenshots = [
        row["screenshot"]
        for row in conn.execute(
            "SELECT DISTINCT screenshot FROM results"
            " WHERE scan_id=? AND screenshot IS NOT NULL",
            (scan_id,),
        ).fetchall()
    ]
    conn.close()
    artifacts.cleanup_screenshots_with_prefix(f"{scan_id}_", keep=screenshots)


def set_scan_status(scan_id: int, status: str, stage: str | None = None):
    conn = _conn()
    conn.execute(
        "UPDATE scans SET status=?, stage=?,"
        " finished_at=CASE WHEN ? IN ('queued','running') THEN NULL"
        " ELSE COALESCE(finished_at, CURRENT_TIMESTAMP) END"
        " WHERE id=?",
        (status, stage, status, scan_id),
    )
    conn.commit()
    conn.close()


def start_scan(scan_id: int):
    conn = _conn()
    conn.execute(
        "UPDATE scans SET status='running', stage='scan', finished_at=NULL"
        " WHERE id=?",
        (scan_id,),
    )
    conn.commit()
    conn.close()


def count_alive(scan_id: int) -> int:
    conn = _conn()
    n = conn.execute(
        "SELECT COUNT(*) c FROM results WHERE scan_id=? AND alive=1",
        (scan_id,),
    ).fetchone()["c"]
    conn.close()
    return n


def fail_scan(scan_id: int):
    conn = _conn()
    conn.execute(
        "UPDATE scans SET status='failed', stage=NULL,"
        " finished_at=CURRENT_TIMESTAMP WHERE id=?",
        (scan_id,),
    )
    conn.commit()
    screenshots = [
        row["screenshot"]
        for row in conn.execute(
            "SELECT DISTINCT screenshot FROM results"
            " WHERE scan_id=? AND screenshot IS NOT NULL",
            (scan_id,),
        ).fetchall()
    ]
    conn.close()
    artifacts.cleanup_screenshots_with_prefix(f"{scan_id}_", keep=screenshots)


def get_scan(scan_id: int) -> dict | None:
    conn = _conn()
    row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_scans(project_id: int) -> list:
    conn = _conn()
    rows = conn.execute(
        "SELECT * FROM scans WHERE project_id=? ORDER BY id DESC", (project_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def running_scan(project_id: int) -> dict | None:
    conn = _conn()
    row = conn.execute(
        "SELECT * FROM scans WHERE project_id=? AND status IN ('queued','running')"
        " ORDER BY id DESC LIMIT 1",
        (project_id,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


# ---------- results ----------

def save_result(r: dict) -> int:
    conn = _conn()
    values = (
        r.get("scan_id"),
        r.get("target_id"),
        _txt(r.get("url")),
        r.get("alive"),
        r.get("status_code"),
        _txt(r.get("final_url")),
        _txt(r.get("title")),
        _txt(r.get("server")),
        r.get("elapsed_ms"),
        json.dumps(r.get("fingerprints", []), ensure_ascii=False),
        r.get("screenshot"),
        _txt(r.get("protection")),
        _txt(r.get("error")),
    )
    cur = conn.execute(
        """INSERT INTO results(scan_id, target_id, url, alive, status_code, final_url,
                               title, server, elapsed_ms, fingerprints, screenshot,
                               protection, error)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(scan_id,target_id) DO NOTHING""",
        values,
    )
    inserted = cur.rowcount == 1
    if inserted:
        conn.execute(
            "UPDATE scans SET done=COALESCE(done,0)+1 WHERE id=?",
            (r.get("scan_id"),),
        )
    else:
        conn.execute(
            """UPDATE results SET url=?, alive=?, status_code=?, final_url=?,
                   title=?, server=?, elapsed_ms=?, fingerprints=?,
                   screenshot=?, protection=?, error=?
               WHERE scan_id=? AND target_id=?""",
            (
                values[2],
                values[3],
                values[4],
                values[5],
                values[6],
                values[7],
                values[8],
                values[9],
                values[10],
                values[11],
                values[12],
                values[0],
                values[1],
            ),
        )
    row = conn.execute(
        "SELECT id FROM results WHERE scan_id=? AND target_id=?",
        (r.get("scan_id"), r.get("target_id")),
    ).fetchone()
    rid = row["id"]
    conn.commit()
    conn.close()
    return rid


def pending_scan_targets(
    scan_id: int, *, after_id: int = 0, limit: int = 200
) -> list[dict]:
    """Snapshot targets that have no result for this scan yet."""
    limit = max(1, min(int(limit), 2000))
    conn = _conn()
    rows = conn.execute(
        """SELECT t.* FROM scan_targets st
           JOIN targets t ON t.id=st.target_id
           LEFT JOIN results r ON r.scan_id=st.scan_id
                              AND r.target_id=st.target_id
           WHERE st.scan_id=? AND st.target_id>? AND r.id IS NULL
           ORDER BY st.target_id LIMIT ?""",
        (scan_id, after_id, limit),
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def update_result(rid: int, fields: dict):
    if "fingerprints" in fields:
        fields["fingerprints"] = json.dumps(fields["fingerprints"], ensure_ascii=False)
    fields = {k: _txt(v) for k, v in fields.items()}
    conn = _conn()
    sets = ", ".join(f"{k}=?" for k in fields)
    conn.execute(f"UPDATE results SET {sets} WHERE id=?", (*fields.values(), rid))
    conn.commit()
    conn.close()


def list_results(scan_id: int, alive_only: bool = False) -> list:
    conn = _conn()
    q = "SELECT * FROM results WHERE scan_id=?"
    if alive_only:
        q += " AND alive=1"
    rows = conn.execute(q + " ORDER BY id", (scan_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def dead_results(scan_id: int) -> list:
    conn = _conn()
    rows = conn.execute(
        "SELECT id, target_id, url FROM results WHERE scan_id=? AND alive=0",
        (scan_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def dead_results_page(
    scan_id: int, *, after_id: int = 0, limit: int = 200
) -> list[dict]:
    limit = max(1, min(int(limit), 2000))
    conn = _conn()
    rows = conn.execute(
        "SELECT id, target_id, url FROM results"
        " WHERE scan_id=? AND alive=0 AND id>? ORDER BY id LIMIT ?",
        (scan_id, after_id, limit),
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_result(rid: int) -> dict | None:
    conn = _conn()
    row = conn.execute(
        """SELECT r.*, s.project_id
           FROM results r JOIN scans s ON s.id = r.scan_id
           WHERE r.id=?""", (rid,)).fetchone()
    conn.close()
    return dict(row) if row else None


def overview() -> dict:
    conn = _conn()
    def one(q):
        return conn.execute(q).fetchone()["n"]
    d = {
        "projects": one("SELECT COUNT(*) AS n FROM projects"),
        "targets": one("SELECT COUNT(*) AS n FROM targets"),
        "scans": one("SELECT COUNT(*) AS n FROM scans"),
        "running": one(
            "SELECT COUNT(*) AS n FROM scans WHERE status IN ('queued','running')"
        ),
        "alive": one(
            """SELECT COUNT(*) AS n FROM (
                   SELECT r.target_id, r.alive FROM results r
                   WHERE r.id = (SELECT MAX(r2.id) FROM results r2
                                 WHERE r2.target_id = r.target_id)
               ) t WHERE alive=1"""
        ),
    }
    d["recent_scans"] = [
        dict(r) for r in conn.execute(
            """SELECT s.*, p.name AS project_name FROM scans s
               JOIN projects p ON p.id = s.project_id
               ORDER BY s.id DESC LIMIT 8"""
        ).fetchall()
    ]
    d["fp_rows"] = [
        r["fingerprints"] for r in conn.execute(
            """SELECT fingerprints FROM results
               WHERE fingerprints != '[]' ORDER BY id DESC LIMIT 3000"""
        ).fetchall()
    ]
    # latest-result view per target: alive / dead / unscanned + status code dist
    d["dead"] = conn.execute(
        """SELECT COUNT(*) AS n FROM (
               SELECT r.target_id, r.alive FROM results r
               WHERE r.id = (SELECT MAX(r2.id) FROM results r2
                             WHERE r2.target_id = r.target_id)
           ) t WHERE alive=0"""
    ).fetchone()["n"]
    d["unscanned"] = conn.execute(
        """SELECT COUNT(*) AS n FROM targets t WHERE NOT EXISTS (
               SELECT 1 FROM results r WHERE r.target_id = t.id
           )"""
    ).fetchone()["n"]
    d["status_dist"] = {
        str(r["status_code"]): r["n"]
        for r in conn.execute(
            """SELECT status_code, COUNT(*) AS n FROM results r
               WHERE r.id = (SELECT MAX(r2.id) FROM results r2
                             WHERE r2.target_id = r.target_id)
               AND status_code IS NOT NULL
               GROUP BY status_code ORDER BY n DESC"""
        ).fetchall()
    }
    conn.close()
    return d


def latest_results_by_target(project_id: int) -> dict:
    """target_id -> latest result row (for showing current state in target table)."""
    conn = _conn()
    rows = conn.execute(
        """SELECT r.* FROM results r
           JOIN targets t ON t.id = r.target_id
           WHERE t.project_id=? AND r.id = (
               SELECT MAX(r2.id) FROM results r2 WHERE r2.target_id = r.target_id
           )""",
        (project_id,),
    ).fetchall()
    conn.close()
    return {r["target_id"]: dict(r) for r in rows}


def pg_size_mb() -> float:
    """Total size of the scan database (PostgreSQL only)."""
    if not PG:
        return 0.0
    conn = _conn()
    row = conn.execute(
        "SELECT pg_database_size(current_database()) AS n"
    ).fetchone()
    conn.close()
    return float(row["n"] or 0) / 1048576
