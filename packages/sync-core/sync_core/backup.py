"""Online SQLite backups (VACUUM INTO), AES-256-GCM encrypted bundles, and client-seed restore."""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto import constant_time_equals, sha256_hex
from .db import SyncDatabase
from .errors import BackupError
from .ids import utc_now_rfc3339, uuidv7, validate_identifier
from .schema import CURRENT_SCHEMA_VERSION

BUNDLE_FORMAT = "sqlite-sync-core-backup-v1"
CIPHER_NAME = "AES-256-GCM"


def generate_backup_key() -> bytes:
    """Generate a 32-byte (256-bit) symmetric encryption key for backups."""
    return os.urandom(32)


def online_vacuum_backup(db: SyncDatabase, dest_path: str | Path) -> Path:
    """Create a consistent online snapshot of a live WAL SQLite database using VACUUM INTO."""
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        dest.unlink()
    # Parameterize path safely via SQLite's bound parameter support in VACUUM INTO
    db.execute("VACUUM INTO ?", (str(dest),))
    return dest


def export_encrypted_backup(
    db: SyncDatabase,
    *,
    output_path: str | Path,
    key: bytes,
    tenant_id: str,
    user_id: str,
    device_id: str,
) -> dict[str, Any]:
    """Snapshot the DB online, encrypt with AES-256-GCM, and write a verified export bundle."""
    if len(key) != 32:
        raise BackupError("AES-256-GCM backup key must be exactly 32 bytes")

    with tempfile.TemporaryDirectory() as tmpdir:
        snapshot_path = Path(tmpdir) / "snapshot.sqlite"
        online_vacuum_backup(db, snapshot_path)
        plaintext = snapshot_path.read_bytes()

    plaintext_sha256 = sha256_hex(plaintext)
    nonce = os.urandom(12)
    created_at = utc_now_rfc3339()
    aad_obj = {
        "format": BUNDLE_FORMAT,
        "cipher": CIPHER_NAME,
        "tenant_id": tenant_id,
        "created_at": created_at,
        "plaintext_sha256": plaintext_sha256,
        "plaintext_size": len(plaintext),
    }
    aad_bytes = json.dumps(aad_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad_bytes)

    bundle = {
        "format": BUNDLE_FORMAT,
        "cipher": CIPHER_NAME,
        "metadata": aad_obj,
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "bundle_sha256": sha256_hex(ciphertext),
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, sort_keys=True, indent=2), encoding="utf-8")

    with db.transaction() as conn:
        conn.execute(
            """
            UPDATE sync_state
            SET last_snapshot_at = ?
            WHERE tenant_id = ? AND user_id = ? AND device_id = ?
            """,
            (created_at, tenant_id, user_id, device_id),
        )

    return bundle["metadata"]


def restore_encrypted_backup(
    *,
    bundle_path: str | Path,
    restore_path: str | Path,
    key: bytes,
    expected_tenant_id: str | None = None,
) -> dict[str, Any]:
    """Decrypt, verify integrity checksum + AAD, and restore an encrypted backup bundle."""
    if len(key) != 32:
        raise BackupError("AES-256-GCM backup key must be exactly 32 bytes")

    bundle_file = Path(bundle_path)
    try:
        bundle = json.loads(bundle_file.read_text(encoding="utf-8"))
    except Exception as exc:
        raise BackupError(f"Invalid backup bundle JSON: {exc}") from exc

    if bundle.get("format") != BUNDLE_FORMAT or bundle.get("cipher") != CIPHER_NAME:
        raise BackupError("Unsupported backup bundle format or cipher")

    metadata = bundle.get("metadata", {})
    if expected_tenant_id is not None and metadata.get("tenant_id") != expected_tenant_id:
        raise BackupError("Backup tenant_id does not match expected tenant")

    try:
        nonce = base64.b64decode(bundle["nonce_b64"], validate=True)
        ciphertext = base64.b64decode(bundle["ciphertext_b64"], validate=True)
    except Exception as exc:
        raise BackupError("Corrupted base64 encoding in backup bundle") from exc

    if not constant_time_equals(sha256_hex(ciphertext), bundle.get("bundle_sha256", "")):
        raise BackupError("Backup bundle ciphertext checksum mismatch")

    aad_bytes = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad_bytes)
    except InvalidTag as exc:
        raise BackupError("Backup authentication failed (wrong key or tampered bundle)") from exc

    actual_sha = sha256_hex(plaintext)
    if not constant_time_equals(actual_sha, metadata.get("plaintext_sha256", "")):
        raise BackupError("Restored SQLite plaintext checksum mismatch")

    dest = Path(restore_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(plaintext)

    # Run integrity_check on restored SQLite database
    check_conn = sqlite3.connect(str(dest))
    try:
        result = check_conn.execute("PRAGMA integrity_check;").fetchone()
        if not result or result[0] != "ok":
            raise BackupError(f"SQLite integrity check failed after restore: {result}")
    finally:
        check_conn.close()

    return metadata


def build_client_seed_push(
    db: SyncDatabase,
    *,
    tenant_id: str,
    device_id: str,
    tables: Iterable[str],
) -> dict[str, Any]:
    """Generate a disaster-recovery push batch from a surviving local SQLite DB.

    Used when the self-hosted relay or domain is wiped/migrated and clients re-seed
    authoritative state without overwriting files.
    """
    now = utc_now_rfc3339()
    changes: list[dict[str, Any]] = []
    for table in tables:
        safe_table = validate_identifier(table, "table_name")
        rows = db.query_all(
            f"SELECT * FROM {safe_table} WHERE tenant_id = ?",
            (tenant_id,),
        )
        for row in rows:
            data = dict(row)
            operation = "DELETE" if int(data.get("is_deleted", 0)) == 1 else "INSERT"
            changes.append(
                {
                    "op_id": uuidv7(),
                    "table_name": safe_table,
                    "row_id": str(data["id"]),
                    "operation": operation,
                    "base_version": 0,
                    "client_timestamp": str(data.get("updated_at") or now),
                    "payload": data,
                }
            )
    return {
        "batch_id": uuidv7(),
        "device_id": device_id,
        "schema_version": CURRENT_SCHEMA_VERSION,
        "changes": changes,
    }
