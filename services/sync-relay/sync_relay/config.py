"""Relay configuration with zero-trust, fail-closed defaults."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field


@dataclass(frozen=True)
class RelayConfig:
    db_path: str = "./data/relay.sqlite"
    host: str = "127.0.0.1"
    port: int = 8443
    token_secret: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    access_token_ttl_seconds: int = 900  # 15 minutes
    refresh_token_ttl_seconds: int = 30 * 24 * 3600  # 30 days
    clock_skew_seconds: int = 30  # ±30s PoP timestamp window
    nonce_ttl_seconds: int = 120  # Must be >= 2 * clock_skew_seconds
    require_verified_email: bool = True
    auth_rate_limit_per_minute: int = 20
    sync_rate_limit_per_minute: int = 120
    default_conflict_policy: str = "server_wins"  # server_wins | lww_field | quarantined
    allowed_tables: frozenset[str] | None = None
    max_body_bytes: int = 5 * 1024 * 1024  # 5 MiB

    @classmethod
    def from_env(cls) -> "RelayConfig":
        secret_hex = os.environ.get("SYNC_RELAY_TOKEN_SECRET_HEX", "")
        if not secret_hex:
            raise ValueError(
                "SYNC_RELAY_TOKEN_SECRET_HEX is required in production (fail-closed)."
            )
        secret_bytes = bytes.fromhex(secret_hex)
        if len(secret_bytes) < 32:
            raise ValueError("SYNC_RELAY_TOKEN_SECRET_HEX must be at least 32 bytes (64 hex chars).")

        tables_env = os.environ.get("SYNC_RELAY_ALLOWED_TABLES", "").strip()
        allowed_tables = (
            frozenset(t.strip() for t in tables_env.split(",") if t.strip())
            if tables_env
            else None
        )
        return cls(
            db_path=os.environ.get("SYNC_RELAY_DB_PATH", "./data/relay.sqlite"),
            host=os.environ.get("SYNC_RELAY_HOST", "127.0.0.1"),
            port=int(os.environ.get("SYNC_RELAY_PORT", "8443")),
            token_secret=secret_bytes,
            clock_skew_seconds=int(os.environ.get("SYNC_RELAY_CLOCK_SKEW_SECONDS", "30")),
            require_verified_email=os.environ.get("SYNC_RELAY_REQUIRE_VERIFIED_EMAIL", "true").lower() == "true",
            default_conflict_policy=os.environ.get("SYNC_RELAY_CONFLICT_POLICY", "server_wins"),
            allowed_tables=allowed_tables,
        )
