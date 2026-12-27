"""Conflict resolution policies and sync_conflicts persistence helpers."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Literal

from .ids import parse_rfc3339, utc_now_rfc3339, uuidv7

ConflictPolicy = Literal["server_wins", "lww_field", "quarantined"]


@dataclass(frozen=True)
class ConflictResolution:
    policy_applied: ConflictPolicy
    resolved: bool
    merged_payload: dict[str, Any] | None
    reason: str


def resolve_conflict(
    policy: ConflictPolicy,
    *,
    local_payload: dict[str, Any] | None,
    remote_payload: dict[str, Any] | None,
    local_timestamp: str,
    remote_timestamp: str,
    reason: str = "version_mismatch",
) -> ConflictResolution:
    """Resolve a row conflict deterministically according to the configured policy."""
    if policy == "server_wins":
        return ConflictResolution(
            policy_applied="server_wins",
            resolved=True,
            merged_payload=remote_payload,
            reason=reason,
        )

    if policy == "lww_field":
        local_dt = parse_rfc3339(local_timestamp)
        remote_dt = parse_rfc3339(remote_timestamp)
        base = dict(remote_payload or {})
        local_map = dict(local_payload or {})
        if local_dt > remote_dt:
            # Local timestamp strictly newer wins on fields it provides.
            for key, value in local_map.items():
                base[key] = value
        return ConflictResolution(
            policy_applied="lww_field",
            resolved=True,
            merged_payload=base,
            reason=f"{reason}:lww_field",
        )

    # quarantined: require explicit manual or app-level resolution
    return ConflictResolution(
        policy_applied="quarantined",
        resolved=False,
        merged_payload=None,
        reason=f"{reason}:quarantined",
    )


def record_conflict(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    user_id: str,
    table_name: str,
    row_id: str,
    op_id: str | None,
    policy_applied: ConflictPolicy,
    local_payload: dict[str, Any] | None,
    remote_payload: dict[str, Any] | None,
    local_version: int | None,
    remote_version: int | None,
    resolved: bool,
    resolution: dict[str, Any] | None = None,
) -> str:
    """Persist a conflict record inside an active SQLite transaction."""
    conflict_id = uuidv7()
    now = utc_now_rfc3339()
    conn.execute(
        """
        INSERT INTO sync_conflicts (
            conflict_id, tenant_id, user_id, table_name, row_id, op_id,
            policy_applied, local_payload_json, remote_payload_json,
            local_version, remote_version, resolved, resolution_json,
            detected_at, resolved_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            conflict_id,
            tenant_id,
            user_id,
            table_name,
            row_id,
            op_id,
            policy_applied,
            json.dumps(local_payload, sort_keys=True) if local_payload is not None else None,
            json.dumps(remote_payload, sort_keys=True) if remote_payload is not None else None,
            local_version,
            remote_version,
            1 if resolved else 0,
            json.dumps(resolution, sort_keys=True) if resolution is not None else None,
            now,
            now if resolved else None,
        ),
    )
    return conflict_id
