"""SQLite WAL storage engine for sync-relay."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sync_core import apply_pragmas

RELAY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS relay_users (
    user_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    email_normalized TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
    verification_token_hash TEXT,
    oidc_subject TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_relay_users_tenant ON relay_users (tenant_id);

CREATE TABLE IF NOT EXISTS relay_refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    device_id TEXT,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES relay_users (user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_relay_refresh_family ON relay_refresh_tokens (family_id);

CREATE TABLE IF NOT EXISTS relay_devices (
    device_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    label TEXT,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    enrolled_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES relay_users (user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_relay_devices_scope ON relay_devices (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS relay_nonces (
    device_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (device_id, nonce)
);

CREATE INDEX IF NOT EXISTS idx_relay_nonces_expires ON relay_nonces (expires_at);

CREATE TABLE IF NOT EXISTS relay_rows (
    tenant_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    row_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    is_deleted INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),
    origin_device_id TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_json TEXT,
    PRIMARY KEY (tenant_id, table_name, row_id)
);

CREATE TABLE IF NOT EXISTS relay_change_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    change_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    row_id TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('INSERT', 'UPDATE', 'DELETE')),
    version INTEGER NOT NULL,
    origin_device_id TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_relay_change_log_tenant_seq ON relay_change_log (tenant_id, seq);

CREATE TABLE IF NOT EXISTS relay_batches (
    batch_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, batch_id)
);

CREATE TABLE IF NOT EXISTS relay_audit_log (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    tenant_id TEXT,
    user_id TEXT,
    device_id TEXT,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_relay_audit_created ON relay_audit_log (created_at);
"""


class RelayStore:
    """Thread-safe SQLite WAL persistence layer for sync-relay."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(
            self.path,
            check_same_thread=False,
            isolation_level=None,
        )
        self.conn.row_factory = sqlite3.Row
        apply_pragmas(self.conn)
        self.conn.executescript(RELAY_SCHEMA_SQL)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
                self.conn.execute("COMMIT")
            except BaseException:
                if self.conn.in_transaction:
                    self.conn.execute("ROLLBACK")
                raise

    def query_one(self, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute(sql, params).fetchone()

    def query_all(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    def close(self) -> None:
        with self._lock:
            self.conn.close()
