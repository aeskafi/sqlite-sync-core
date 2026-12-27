"""PII-redacted structured audit logger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from sync_core import utc_now_rfc3339, uuidv7

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "email",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "signature",
        "x-signature",
        "secret",
        "payload",
        "payload_json",
        "local_payload",
        "remote_payload",
    }
)


def hash_pii(value: str) -> str:
    """One-way truncated SHA-256 fingerprint for correlating redacted identifiers."""
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def redact_dict(data: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively strip/redact PII and secret fields from audit event metadata."""
    if not data:
        return {}
    out: dict[str, Any] = {}
    for key, value in data.items():
        lower_key = key.lower()
        if lower_key in SENSITIVE_KEYS:
            out[key] = "[REDACTED]"
        elif isinstance(value, dict):
            out[key] = redact_dict(value)
        elif isinstance(value, str) and "@" in value and "." in value:
            out[key] = hash_pii(value)
        else:
            out[key] = value
    return out


class AuditLogger:
    """Persists PII-redacted security and sync audit events."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def log(
        self,
        *,
        event_type: str,
        outcome: str,
        tenant_id: str | None = None,
        user_id: str | None = None,
        device_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> str:
        event_id = uuidv7()
        redacted = json.dumps(redact_dict(details), sort_keys=True)
        self._conn.execute(
            """
            INSERT INTO relay_audit_log (
                event_id, event_type, outcome, tenant_id, user_id, device_id, details_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                event_type,
                outcome,
                tenant_id,
                user_id,
                device_id,
                redacted,
                utc_now_rfc3339(),
            ),
        )
        return event_id
