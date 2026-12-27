"""Typed error hierarchy for sqlite-sync-core."""

from __future__ import annotations


class SyncCoreError(Exception):
    """Base error for all sync-core failures."""


class SchemaValidationError(SyncCoreError):
    """Raised when an application table or identifier violates sync invariants."""


class AuthError(SyncCoreError):
    """Raised on authentication, authorization, or tenant-scoping failure."""


class SignatureError(SyncCoreError):
    """Raised when Ed25519 PoP signing or verification fails."""


class ReplayError(SignatureError):
    """Raised when a nonce is replayed or timestamp is outside allowed clock skew."""


class BackupError(SyncCoreError):
    """Raised when backup export, verification, or restore fails."""


class TransportError(SyncCoreError):
    """Raised on network or HTTP relay transport failures."""

    def __init__(self, message: str, status_code: int | None = None, body: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body
