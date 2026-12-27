-- Migration v1: Mandatory SQLite sync core schema
-- Applied inside a transaction after setting WAL/FK/busy_timeout/synchronous pragmas.

CREATE TABLE IF NOT EXISTS sync_state (
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    last_pulled_cursor TEXT NOT NULL DEFAULT '0',
    last_pushed_batch_id TEXT,
    last_snapshot_at TEXT,
    schema_version INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, user_id, device_id)
);

CREATE TABLE IF NOT EXISTS sync_outbox (
    op_id TEXT PRIMARY KEY,
    batch_id TEXT,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    row_id TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('INSERT', 'UPDATE', 'DELETE')),
    payload_json TEXT,
    base_version INTEGER NOT NULL DEFAULT 0,
    client_timestamp TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'IN_FLIGHT', 'ACKED', 'FAILED', 'CONFLICT')),
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_outbox_status_created
    ON sync_outbox (status, created_at);

CREATE INDEX IF NOT EXISTS idx_sync_outbox_batch
    ON sync_outbox (batch_id);

CREATE INDEX IF NOT EXISTS idx_sync_outbox_scope
    ON sync_outbox (tenant_id, user_id, device_id);

CREATE TABLE IF NOT EXISTS sync_conflicts (
    conflict_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    row_id TEXT NOT NULL,
    op_id TEXT,
    policy_applied TEXT NOT NULL CHECK (policy_applied IN ('server_wins', 'lww_field', 'quarantined')),
    local_payload_json TEXT,
    remote_payload_json TEXT,
    local_version INTEGER,
    remote_version INTEGER,
    resolved INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1)),
    resolution_json TEXT,
    detected_at TEXT NOT NULL,
    resolved_at TEXT,
    FOREIGN KEY (op_id) REFERENCES sync_outbox (op_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_conflicts_resolved_detected
    ON sync_conflicts (resolved, detected_at);

CREATE INDEX IF NOT EXISTS idx_sync_conflicts_row
    ON sync_conflicts (tenant_id, table_name, row_id);

CREATE TABLE IF NOT EXISTS sync_applied_cursors (
    cursor_id TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);
