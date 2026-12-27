"""Mandatory SQLite pragmas, Migration v1 loader, and app-table schema validation."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from .errors import SchemaValidationError
from .ids import SYNC_REQUIRED_COLUMNS, utc_now_rfc3339, validate_identifier

MANDATORY_PRAGMAS: tuple[str, ...] = (
    "PRAGMA journal_mode = WAL;",
    "PRAGMA foreign_keys = ON;",
    "PRAGMA busy_timeout = 5000;",
    "PRAGMA synchronous = NORMAL;",
)

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
CURRENT_SCHEMA_VERSION = 1


def apply_pragmas(conn: sqlite3.Connection) -> dict[str, str]:
    """Apply mandatory WAL, foreign keys, busy_timeout, and synchronous pragmas."""
    applied: dict[str, str] = {}
    for pragma in MANDATORY_PRAGMAS:
        cursor = conn.execute(pragma)
        row = cursor.fetchone()
        key = pragma.split("=")[0].replace("PRAGMA", "").strip().lower()
        applied[key] = str(row[0]) if row is not None else "ok"
    return applied


def run_migrations(conn: sqlite3.Connection) -> int:
    """Apply all pending SQL migrations idempotently and return the schema version."""
    apply_pragmas(conn)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sync_schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
        """
    )
    row = conn.execute("SELECT MAX(version) FROM sync_schema_migrations").fetchone()
    current = int(row[0]) if row and row[0] is not None else 0

    migrations = sorted(MIGRATIONS_DIR.glob("v*.sql"))
    for path in migrations:
        prefix = path.stem.split("_", 1)[0]
        version = int(prefix.lstrip("v"))
        if version <= current:
            continue
        sql = path.read_text(encoding="utf-8")
        conn.executescript(sql)
        conn.execute(
            "INSERT OR IGNORE INTO sync_schema_migrations (version, applied_at) VALUES (?, ?)",
            (version, utc_now_rfc3339()),
        )
        conn.commit()
        current = version

    return current


def ensure_sync_state(
    conn: sqlite3.Connection,
    tenant_id: str,
    user_id: str,
    device_id: str,
    schema_version: int = CURRENT_SCHEMA_VERSION,
) -> dict[str, object]:
    """Ensure a sync_state row exists for the scoped (tenant, user, device) tuple."""
    conn.execute(
        """
        INSERT OR IGNORE INTO sync_state (
            tenant_id, user_id, device_id, last_pulled_cursor, schema_version
        ) VALUES (?, ?, ?, '0', ?)
        """,
        (tenant_id, user_id, device_id, schema_version),
    )
    row = conn.execute(
        """
        SELECT tenant_id, user_id, device_id, last_pulled_cursor,
               last_pushed_batch_id, last_snapshot_at, schema_version
        FROM sync_state
        WHERE tenant_id = ? AND user_id = ? AND device_id = ?
        """,
        (tenant_id, user_id, device_id),
    ).fetchone()
    return dict(row) if isinstance(row, sqlite3.Row) else {
        "tenant_id": row[0],
        "user_id": row[1],
        "device_id": row[2],
        "last_pulled_cursor": row[3],
        "last_pushed_batch_id": row[4],
        "last_snapshot_at": row[5],
        "schema_version": row[6],
    }


def validate_app_table_schema(conn: sqlite3.Connection, table_name: str) -> list[str]:
    """Verify an application table contains all mandatory sync metadata columns."""
    safe_table = validate_identifier(table_name, "table_name")
    rows = conn.execute(f"PRAGMA table_info({safe_table})").fetchall()
    if not rows:
        raise SchemaValidationError(f"Table {safe_table!r} does not exist")
    columns = {r[1] for r in rows}
    missing = [col for col in SYNC_REQUIRED_COLUMNS if col not in columns]
    if missing:
        raise SchemaValidationError(
            f"Table {safe_table!r} is missing mandatory sync columns: {', '.join(missing)}"
        )
    return sorted(columns)


def build_sync_table_ddl(table_name: str, extra_columns_sql: list[str] | None = None) -> str:
    """Build CREATE TABLE DDL for a sync-enabled application table."""
    safe_table = validate_identifier(table_name, "table_name")
    cols = [
        "id TEXT PRIMARY KEY",
        "tenant_id TEXT NOT NULL",
        "version INTEGER NOT NULL DEFAULT 1",
        "updated_at TEXT NOT NULL",
        "updated_by_device_id TEXT NOT NULL",
        "is_deleted INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1))",
    ]
    if extra_columns_sql:
        cols.extend(extra_columns_sql)
    joined = ",\n    ".join(cols)
    return (
        f"CREATE TABLE IF NOT EXISTS {safe_table} (\n    {joined}\n);\n"
        f"CREATE INDEX IF NOT EXISTS idx_{safe_table}_tenant_updated "
        f"ON {safe_table} (tenant_id, updated_at);"
    )
