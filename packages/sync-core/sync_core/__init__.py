"""sqlite-sync-core: headless, security-first local-first SQLite sync core."""

from .backup import (
    BUNDLE_FORMAT,
    CIPHER_NAME,
    build_client_seed_push,
    export_encrypted_backup,
    generate_backup_key,
    online_vacuum_backup,
    restore_encrypted_backup,
)
from .client import SyncClient, SyncCycleResult
from .conflicts import ConflictPolicy, ConflictResolution, record_conflict, resolve_conflict
from .crypto import (
    DeviceSigner,
    InMemoryKeyStore,
    KeyStore,
    SignedHeaders,
    build_signing_payload,
    constant_time_equals,
    sha256_hex,
    verify_ed25519_signature,
)
from .db import SyncDatabase
from .errors import (
    AuthError,
    BackupError,
    ReplayError,
    SchemaValidationError,
    SignatureError,
    SyncCoreError,
    TransportError,
)
from .ids import SYNC_REQUIRED_COLUMNS, parse_rfc3339, utc_now_rfc3339, uuidv7, validate_identifier
from .outbox import OutboxEntry, OutboxManager, SyncScope
from .schema import (
    CURRENT_SCHEMA_VERSION,
    MANDATORY_PRAGMAS,
    apply_pragmas,
    build_sync_table_ddl,
    ensure_sync_state,
    run_migrations,
    validate_app_table_schema,
)

__all__ = [
    "AuthError",
    "BUNDLE_FORMAT",
    "BackupError",
    "CIPHER_NAME",
    "CURRENT_SCHEMA_VERSION",
    "ConflictPolicy",
    "ConflictResolution",
    "DeviceSigner",
    "InMemoryKeyStore",
    "KeyStore",
    "MANDATORY_PRAGMAS",
    "OutboxEntry",
    "OutboxManager",
    "ReplayError",
    "SYNC_REQUIRED_COLUMNS",
    "SchemaValidationError",
    "SignatureError",
    "SignedHeaders",
    "SyncClient",
    "SyncCoreError",
    "SyncDatabase",
    "SyncCycleResult",
    "SyncScope",
    "TransportError",
    "apply_pragmas",
    "build_client_seed_push",
    "build_signing_payload",
    "build_sync_table_ddl",
    "constant_time_equals",
    "ensure_sync_state",
    "export_encrypted_backup",
    "generate_backup_key",
    "online_vacuum_backup",
    "parse_rfc3339",
    "record_conflict",
    "resolve_conflict",
    "restore_encrypted_backup",
    "run_migrations",
    "sha256_hex",
    "utc_now_rfc3339",
    "uuidv7",
    "validate_app_table_schema",
    "validate_identifier",
    "verify_ed25519_signature",
]
