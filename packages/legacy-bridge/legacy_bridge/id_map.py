"""legacy_id_map table helpers for non-destructive legacy-PK to UUIDv7 mapping."""

from __future__ import annotations

import sqlite3
from typing import Iterable

from sync_core import SyncDatabase, utc_now_rfc3339, uuidv7, validate_identifier

LEGACY_ID_MAP_DDL = """
CREATE TABLE IF NOT EXISTS legacy_id_map (
    tenant_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    legacy_id TEXT NOT NULL,
    sync_id TEXT NOT NULL UNIQUE,
    migrated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, table_name, legacy_id)
);

CREATE INDEX IF NOT EXISTS idx_legacy_id_map_sync_id
    ON legacy_id_map (sync_id);
"""


class LegacyIdMap:
    """Bidirectional, tenant-scoped mapping between legacy primary keys and UUIDv7 sync IDs."""

    def __init__(self, db: SyncDatabase, tenant_id: str) -> None:
        self.db = db
        self.tenant_id = tenant_id
        self.db.conn.executescript(LEGACY_ID_MAP_DDL)

    def get_or_create_sync_id(
        self,
        table_name: str,
        legacy_id: str | int,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> str:
        """Return the existing UUIDv7 sync_id for a legacy PK, or mint and persist one."""
        safe_table = validate_identifier(table_name, "table_name")
        legacy_key = str(legacy_id)
        if conn is not None:
            return self._get_or_create(conn, safe_table, legacy_key)
        with self.db.transaction() as tx:
            return self._get_or_create(tx, safe_table, legacy_key)

    def _get_or_create(self, conn: sqlite3.Connection, safe_table: str, legacy_key: str) -> str:
        row = conn.execute(
            """
            SELECT sync_id FROM legacy_id_map
            WHERE tenant_id = ? AND table_name = ? AND legacy_id = ?
            """,
            (self.tenant_id, safe_table, legacy_key),
        ).fetchone()
        if row is not None:
            return str(row[0])

        new_sync_id = uuidv7()
        conn.execute(
            """
            INSERT INTO legacy_id_map (tenant_id, table_name, legacy_id, sync_id, migrated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (self.tenant_id, safe_table, legacy_key, new_sync_id, utc_now_rfc3339()),
        )
        return new_sync_id

    def resolve_sync_id(self, table_name: str, legacy_id: str | int) -> str | None:
        safe_table = validate_identifier(table_name, "table_name")
        row = self.db.query_one(
            """
            SELECT sync_id FROM legacy_id_map
            WHERE tenant_id = ? AND table_name = ? AND legacy_id = ?
            """,
            (self.tenant_id, safe_table, str(legacy_id)),
        )
        return str(row["sync_id"]) if row is not None else None

    def resolve_legacy_id(self, table_name: str, sync_id: str) -> str | None:
        safe_table = validate_identifier(table_name, "table_name")
        row = self.db.query_one(
            """
            SELECT legacy_id FROM legacy_id_map
            WHERE tenant_id = ? AND table_name = ? AND sync_id = ?
            """,
            (self.tenant_id, safe_table, sync_id),
        )
        return str(row["legacy_id"]) if row is not None else None

    def bulk_register(self, table_name: str, legacy_ids: Iterable[str | int]) -> dict[str, str]:
        """Idempotently map a batch of legacy IDs in a single transaction."""
        safe_table = validate_identifier(table_name, "table_name")
        mapping: dict[str, str] = {}
        with self.db.transaction() as tx:
            for lid in legacy_ids:
                mapping[str(lid)] = self._get_or_create(tx, safe_table, str(lid))
        return mapping
