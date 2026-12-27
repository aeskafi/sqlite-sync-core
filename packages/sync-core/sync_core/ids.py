"""UUIDv7 generator and RFC3339 UTC timestamp utilities."""

from __future__ import annotations

import os
import re
import time
from datetime import datetime, timezone

IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SYNC_REQUIRED_COLUMNS = (
    "id",
    "tenant_id",
    "version",
    "updated_at",
    "updated_by_device_id",
    "is_deleted",
)


def utc_now_rfc3339() -> str:
    """Return current UTC timestamp in RFC3339 format with millisecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_rfc3339(value: str) -> datetime:
    """Parse an RFC3339 UTC timestamp string into an aware datetime."""
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def uuidv7(timestamp_ms: int | None = None) -> str:
    """Generate a time-ordered UUIDv7 string per RFC 9562."""
    if timestamp_ms is None:
        timestamp_ms = time.time_ns() // 1_000_000
    ts = timestamp_ms & ((1 << 48) - 1)
    rand_bytes = os.urandom(10)
    rand_a = int.from_bytes(rand_bytes[:2], "big") & 0x0FFF
    rand_b = int.from_bytes(rand_bytes[2:], "big") & ((1 << 62) - 1)

    value = (ts << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
    hex_str = f"{value:032x}"
    return f"{hex_str[0:8]}-{hex_str[8:12]}-{hex_str[12:16]}-{hex_str[16:20]}-{hex_str[20:32]}"


def validate_identifier(name: str, kind: str = "identifier") -> str:
    """Strictly validate SQL identifiers to prevent injection."""
    if not isinstance(name, str) or not IDENTIFIER_RE.match(name):
        raise ValueError(f"Invalid SQL {kind}: {name!r}")
    return name
