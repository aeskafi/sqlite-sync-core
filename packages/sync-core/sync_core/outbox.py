"""Idempotent outbox queue, delta batching, retries, and atomic pull applicator."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from .conflicts import ConflictPolicy, record_conflict
from .db import SyncDatabase
from .ids import utc_now_rfc3339, uuidv7, validate_identifier
from .schema import CURRENT_SCHEMA_VERSION, ensure_sync_state, validate_app_table_schema

VALID_OPERATIONS = frozenset({"INSERT", "UPDATE", "DELETE"})


@dataclass(frozen=True)
class SyncScope:
    tenant_id: str
    user_id: str
    device_id: str


@dataclass(frozen=True)
class OutboxEntry:
    op_id: str
    batch_id: str | None
    table_name: str
    row_id: str
    operation: str
    base_version: int
    client_timestamp: str
    payload: dict[str, Any] | None
    status: str
    attempt_count: int


def _upsert_row_no_outbox(
    conn: sqlite3.Connection,
    table_name: str,
    tenant_id: str,
    row_id: str,
    operation: str,
    version: int,
    origin_device_id: str,
    updated_at: str,
    payload: dict[str, Any] | None,
) -> None:
    """Apply a remote change directly to an application table without touching sync_outbox."""
    safe_table = validate_identifier(table_name, "table_name")
    allowed_cols = set(validate_app_table_schema(conn, safe_table))

    if operation == "DELETE":
        existing = conn.execute(
            f"SELECT id FROM {safe_table} WHERE id = ? AND tenant_id = ?",
            (row_id, tenant_id),
        ).fetchone()
        if existing is not None:
            conn.execute(
                f"""
                UPDATE {safe_table}
                SET is_deleted = 1,
                    version = ?,
                    updated_at = ?,
                    updated_by_device_id = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (version, updated_at, origin_device_id, row_id, tenant_id),
            )
        else:
            # Insert tombstone row if absent so deletions remain causal.
            data: dict[str, Any] = {
                "id": row_id,
                "tenant_id": tenant_id,
                "version": version,
                "updated_at": updated_at,
                "updated_by_device_id": origin_device_id,
                "is_deleted": 1,
            }
            if payload:
                for k, v in payload.items():
                    if k in allowed_cols and k not in data:
                        data[k] = v
            cols = [validate_identifier(c, "column") for c in data.keys()]
            placeholders = ", ".join("?" for _ in cols)
            col_sql = ", ".join(cols)
            conn.execute(
                f"INSERT OR REPLACE INTO {safe_table} ({col_sql}) VALUES ({placeholders})",
                tuple(data.values()),
            )
        return

    merged: dict[str, Any] = dict(payload or {})
    merged["id"] = row_id
    merged["tenant_id"] = tenant_id
    merged["version"] = version
    merged["updated_at"] = updated_at
    merged["updated_by_device_id"] = origin_device_id
    merged.setdefault("is_deleted", 0)

    cols = [validate_identifier(k, "column") for k in merged.keys() if k in allowed_cols]
    values = tuple(merged[k] for k in cols)
    placeholders = ", ".join("?" for _ in cols)
    col_sql = ", ".join(cols)
    update_cols = [c for c in cols if c not in ("id", "tenant_id")]
    update_sql = ", ".join(f"{c} = excluded.{c}" for c in update_cols)

    conn.execute(
        f"""
        INSERT INTO {safe_table} ({col_sql}) VALUES ({placeholders})
        ON CONFLICT(id) DO UPDATE SET {update_sql}
        WHERE {safe_table}.tenant_id = excluded.tenant_id
        """,
        values,
    )


class OutboxManager:
    """Manages local mutations, idempotent outbox batching, retries, and pull application."""

    def __init__(
        self,
        db: SyncDatabase,
        scope: SyncScope,
        *,
        allowed_tables: Iterable[str] | None = None,
        conflict_policy: ConflictPolicy = "server_wins",
        max_retries: int = 5,
    ) -> None:
        self.db = db
        self.scope = scope
        self.allowed_tables = (
            frozenset(validate_identifier(t, "table_name") for t in allowed_tables)
            if allowed_tables is not None
            else None
        )
        self.conflict_policy = conflict_policy
        self.max_retries = max_retries
        with self.db.transaction():
            ensure_sync_state(
                self.db.conn,
                scope.tenant_id,
                scope.user_id,
                scope.device_id,
                CURRENT_SCHEMA_VERSION,
            )

    def _assert_table_allowed(self, table_name: str) -> str:
        safe = validate_identifier(table_name, "table_name")
        if self.allowed_tables is not None and safe not in self.allowed_tables:
            raise ValueError(f"Table {safe!r} is not allow-listed for sync")
        return safe

    def enqueue(
        self,
        conn: sqlite3.Connection,
        *,
        table_name: str,
        row_id: str,
        operation: str,
        payload: dict[str, Any] | None,
        base_version: int = 0,
        op_id: str | None = None,
        client_timestamp: str | None = None,
    ) -> str:
        """Enqueue a local mutation inside the caller's active SQLite transaction."""
        safe_table = self._assert_table_allowed(table_name)
        op_upper = operation.upper()
        if op_upper not in VALID_OPERATIONS:
            raise ValueError(f"Unsupported sync operation: {operation!r}")

        oid = op_id or uuidv7()
        now = client_timestamp or utc_now_rfc3339()
        payload_json = json.dumps(payload, sort_keys=True) if payload is not None else None
        conn.execute(
            """
            INSERT INTO sync_outbox (
                op_id, batch_id, tenant_id, user_id, device_id,
                table_name, row_id, operation, payload_json,
                base_version, client_timestamp, status, attempt_count,
                last_error, created_at, updated_at
            ) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, NULL, ?, ?)
            """,
            (
                oid,
                self.scope.tenant_id,
                self.scope.user_id,
                self.scope.device_id,
                safe_table,
                row_id,
                op_upper,
                payload_json,
                base_version,
                now,
                now,
                now,
            ),
        )
        return oid

    def write_and_enqueue(
        self,
        *,
        table_name: str,
        row_id: str,
        operation: str,
        payload: dict[str, Any] | None,
    ) -> str:
        """Atomically apply a local change to the app table AND enqueue it in sync_outbox."""
        safe_table = self._assert_table_allowed(table_name)
        op_upper = operation.upper()
        if op_upper not in VALID_OPERATIONS:
            raise ValueError(f"Unsupported sync operation: {operation!r}")
        now = utc_now_rfc3339()

        with self.db.transaction() as conn:
            row = conn.execute(
                f"SELECT version FROM {safe_table} WHERE id = ? AND tenant_id = ?",
                (row_id, self.scope.tenant_id),
            ).fetchone()
            base_version = int(row[0]) if row is not None else 0
            next_version = base_version + 1 if op_upper != "INSERT" or row is not None else 1

            _upsert_row_no_outbox(
                conn,
                safe_table,
                self.scope.tenant_id,
                row_id,
                op_upper,
                next_version,
                self.scope.device_id,
                now,
                payload,
            )
            return self.enqueue(
                conn,
                table_name=safe_table,
                row_id=row_id,
                operation=op_upper,
                payload=payload,
                base_version=base_version,
                client_timestamp=now,
            )

    def claim_batch(self, limit: int = 100, batch_id: str | None = None) -> tuple[str, list[OutboxEntry]] | None:
        """Claim a batch of PENDING (or retryable FAILED) outbox items as IN_FLIGHT."""
        now = utc_now_rfc3339()
        with self.db.transaction() as conn:
            # First resume any in-flight batch for crash-safe idempotency
            inflight = conn.execute(
                """
                SELECT op_id, batch_id, table_name, row_id, operation,
                       base_version, client_timestamp, payload_json, status, attempt_count
                FROM sync_outbox
                WHERE tenant_id = ? AND user_id = ? AND device_id = ?
                  AND status = 'IN_FLIGHT'
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (self.scope.tenant_id, self.scope.user_id, self.scope.device_id, limit),
            ).fetchall()

            if inflight:
                bid = inflight[0]["batch_id"] or batch_id or uuidv7()
                entries = [
                    OutboxEntry(
                        op_id=r["op_id"],
                        batch_id=bid,
                        table_name=r["table_name"],
                        row_id=r["row_id"],
                        operation=r["operation"],
                        base_version=int(r["base_version"]),
                        client_timestamp=r["client_timestamp"],
                        payload=json.loads(r["payload_json"]) if r["payload_json"] else None,
                        status="IN_FLIGHT",
                        attempt_count=int(r["attempt_count"]) + 1,
                    )
                    for r in inflight
                ]
                for e in entries:
                    conn.execute(
                        """
                        UPDATE sync_outbox
                        SET batch_id = ?, attempt_count = attempt_count + 1, updated_at = ?
                        WHERE op_id = ?
                        """,
                        (bid, now, e.op_id),
                    )
                return bid, entries

            rows = conn.execute(
                """
                SELECT op_id, batch_id, table_name, row_id, operation,
                       base_version, client_timestamp, payload_json, status, attempt_count
                FROM sync_outbox
                WHERE tenant_id = ? AND user_id = ? AND device_id = ?
                  AND status IN ('PENDING', 'FAILED')
                  AND attempt_count < ?
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (
                    self.scope.tenant_id,
                    self.scope.user_id,
                    self.scope.device_id,
                    self.max_retries,
                    limit,
                ),
            ).fetchall()
            if not rows:
                return None

            bid = batch_id or uuidv7()
            entries = []
            for r in rows:
                conn.execute(
                    """
                    UPDATE sync_outbox
                    SET batch_id = ?, status = 'IN_FLIGHT',
                        attempt_count = attempt_count + 1, updated_at = ?
                    WHERE op_id = ?
                    """,
                    (bid, now, r["op_id"]),
                )
                entries.append(
                    OutboxEntry(
                        op_id=r["op_id"],
                        batch_id=bid,
                        table_name=r["table_name"],
                        row_id=r["row_id"],
                        operation=r["operation"],
                        base_version=int(r["base_version"]),
                        client_timestamp=r["client_timestamp"],
                        payload=json.loads(r["payload_json"]) if r["payload_json"] else None,
                        status="IN_FLIGHT",
                        attempt_count=int(r["attempt_count"]) + 1,
                    )
                )
            return bid, entries

    def build_push_payload(self, batch_id: str, entries: list[OutboxEntry]) -> dict[str, Any]:
        """Build the POST /v1/sync/push JSON payload contract."""
        return {
            "batch_id": batch_id,
            "device_id": self.scope.device_id,
            "schema_version": CURRENT_SCHEMA_VERSION,
            "changes": [
                {
                    "op_id": e.op_id,
                    "table_name": e.table_name,
                    "row_id": e.row_id,
                    "operation": e.operation,
                    "base_version": e.base_version,
                    "client_timestamp": e.client_timestamp,
                    "payload": e.payload,
                }
                for e in entries
            ],
        }

    def mark_batch_failed(self, batch_id: str, error_message: str) -> None:
        """Record a transport or server failure on an IN_FLIGHT batch for retry."""
        now = utc_now_rfc3339()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE sync_outbox
                SET status = 'FAILED', last_error = ?, updated_at = ?
                WHERE batch_id = ? AND tenant_id = ? AND user_id = ? AND device_id = ?
                  AND status = 'IN_FLIGHT'
                """,
                (
                    error_message[:500],
                    now,
                    batch_id,
                    self.scope.tenant_id,
                    self.scope.user_id,
                    self.scope.device_id,
                ),
            )

    def apply_push_response(self, response: dict[str, Any]) -> None:
        """Persist ACKED, CONFLICT, and rejected outcomes from POST /v1/sync/push."""
        now = utc_now_rfc3339()
        batch_id = response["batch_id"]
        accepted = response.get("accepted_op_ids", [])
        conflicts = response.get("conflicts", [])
        rejected = response.get("rejected", [])

        with self.db.transaction() as conn:
            for op_id in accepted:
                conn.execute(
                    """
                    UPDATE sync_outbox
                    SET status = 'ACKED', last_error = NULL, updated_at = ?
                    WHERE op_id = ? AND tenant_id = ?
                    """,
                    (now, op_id, self.scope.tenant_id),
                )

            for conflict in conflicts:
                op_id = conflict["op_id"]
                outbox_row = conn.execute(
                    "SELECT payload_json, base_version FROM sync_outbox WHERE op_id = ?",
                    (op_id,),
                ).fetchone()
                local_payload = (
                    json.loads(outbox_row["payload_json"])
                    if outbox_row and outbox_row["payload_json"]
                    else None
                )
                local_version = int(outbox_row["base_version"]) if outbox_row else None
                policy = conflict.get("policy_applied", self.conflict_policy)
                resolved = policy != "quarantined"
                server_payload = conflict.get("server_payload")
                server_version = conflict.get("server_version")

                conn.execute(
                    """
                    UPDATE sync_outbox
                    SET status = 'CONFLICT', last_error = ?, updated_at = ?
                    WHERE op_id = ? AND tenant_id = ?
                    """,
                    (conflict.get("reason", "conflict"), now, op_id, self.scope.tenant_id),
                )
                record_conflict(
                    conn,
                    tenant_id=self.scope.tenant_id,
                    user_id=self.scope.user_id,
                    table_name=conflict["table_name"],
                    row_id=conflict["row_id"],
                    op_id=op_id,
                    policy_applied=policy,
                    local_payload=local_payload,
                    remote_payload=server_payload,
                    local_version=local_version,
                    remote_version=server_version,
                    resolved=resolved,
                    resolution={"applied_server_version": server_version} if resolved else None,
                )
                if policy == "server_wins" and server_payload is not None and server_version is not None:
                    # Apply server truth locally WITHOUT re-enqueuing to sync_outbox.
                    _upsert_row_no_outbox(
                        conn,
                        conflict["table_name"],
                        self.scope.tenant_id,
                        conflict["row_id"],
                        "DELETE" if server_payload.get("is_deleted") else "UPDATE",
                        int(server_version),
                        str(server_payload.get("updated_by_device_id", "server")),
                        str(server_payload.get("updated_at", now)),
                        server_payload,
                    )

            for item in rejected:
                op_id = item.get("op_id")
                reason = item.get("reason", "rejected")
                if op_id:
                    conn.execute(
                        """
                        UPDATE sync_outbox
                        SET status = 'FAILED', last_error = ?, attempt_count = ?, updated_at = ?
                        WHERE op_id = ? AND tenant_id = ?
                        """,
                        (reason, self.max_retries, now, op_id, self.scope.tenant_id),
                    )

            conn.execute(
                """
                UPDATE sync_state
                SET last_pushed_batch_id = ?
                WHERE tenant_id = ? AND user_id = ? AND device_id = ?
                """,
                (batch_id, self.scope.tenant_id, self.scope.user_id, self.scope.device_id),
            )

    def get_last_pulled_cursor(self) -> str:
        row = self.db.query_one(
            """
            SELECT last_pulled_cursor FROM sync_state
            WHERE tenant_id = ? AND user_id = ? AND device_id = ?
            """,
            (self.scope.tenant_id, self.scope.user_id, self.scope.device_id),
        )
        return str(row["last_pulled_cursor"]) if row else "0"

    def apply_pull_response(
        self,
        response: dict[str, Any],
        *,
        on_before_commit: Callable[[sqlite3.Connection], None] | None = None,
    ) -> int:
        """Apply a pulled delta batch inside a single SQLite transaction.

        Guarantees:
        - NEVER re-enqueues applied changes into sync_outbox.
        - Advances last_pulled_cursor ONLY when the transaction commits.
        - Deduplicates already-applied change_ids via sync_applied_cursors.
        """
        changes = response.get("changes", [])
        next_cursor = str(response["next_cursor"])
        now = utc_now_rfc3339()
        applied_count = 0

        with self.db.transaction() as conn:
            for change in changes:
                change_id = str(change["change_id"])
                seen = conn.execute(
                    "SELECT 1 FROM sync_applied_cursors WHERE cursor_id = ?",
                    (change_id,),
                ).fetchone()
                if seen is not None:
                    continue

                table_name = self._assert_table_allowed(str(change["table_name"]))
                row_id = str(change["row_id"])
                operation = str(change["operation"]).upper()
                version = int(change["version"])
                origin_device_id = str(change["origin_device_id"])
                updated_at = str(change["updated_at"])
                payload = change.get("payload")

                _upsert_row_no_outbox(
                    conn,
                    table_name,
                    self.scope.tenant_id,
                    row_id,
                    operation,
                    version,
                    origin_device_id,
                    updated_at,
                    payload,
                )
                conn.execute(
                    "INSERT INTO sync_applied_cursors (cursor_id, applied_at) VALUES (?, ?)",
                    (change_id, now),
                )
                applied_count += 1

            if on_before_commit is not None:
                on_before_commit(conn)

            # Advance cursor ONLY as the final step before commit.
            conn.execute(
                """
                UPDATE sync_state
                SET last_pulled_cursor = ?
                WHERE tenant_id = ? AND user_id = ? AND device_id = ?
                """,
                (next_cursor, self.scope.tenant_id, self.scope.user_id, self.scope.device_id),
            )

        return applied_count

    def diagnostics(self) -> dict[str, Any]:
        """Minimal, headless status & diagnostic snapshot (no PII)."""
        state = self.db.query_one(
            """
            SELECT last_pulled_cursor, last_pushed_batch_id, last_snapshot_at, schema_version
            FROM sync_state
            WHERE tenant_id = ? AND user_id = ? AND device_id = ?
            """,
            (self.scope.tenant_id, self.scope.user_id, self.scope.device_id),
        )
        counts_rows = self.db.query_all(
            """
            SELECT status, COUNT(*) AS cnt FROM sync_outbox
            WHERE tenant_id = ? AND user_id = ? AND device_id = ?
            GROUP BY status
            """,
            (self.scope.tenant_id, self.scope.user_id, self.scope.device_id),
        )
        open_conflicts = self.db.query_one(
            """
            SELECT COUNT(*) AS cnt FROM sync_conflicts
            WHERE tenant_id = ? AND user_id = ? AND resolved = 0
            """,
            (self.scope.tenant_id, self.scope.user_id),
        )
        return {
            "tenant_id": self.scope.tenant_id,
            "device_id": self.scope.device_id,
            "last_pulled_cursor": state["last_pulled_cursor"] if state else "0",
            "last_pushed_batch_id": state["last_pushed_batch_id"] if state else None,
            "last_snapshot_at": state["last_snapshot_at"] if state else None,
            "schema_version": int(state["schema_version"]) if state else 0,
            "outbox_counts": {r["status"]: int(r["cnt"]) for r in counts_rows},
            "unresolved_conflicts": int(open_conflicts["cnt"]) if open_conflicts else 0,
        }
