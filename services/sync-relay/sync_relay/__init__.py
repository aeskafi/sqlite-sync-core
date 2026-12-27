"""sync-relay: self-hosted zero-trust relay and auth service for sqlite-sync-core."""

from .audit import AuditLogger, hash_pii, redact_dict
from .auth import AccessClaims, AuthManager, OIDCVerifierHook, PasskeyVerifierHook, SlidingWindowRateLimiter
from .config import RelayConfig
from .server import create_relay_server
from .service import InvalidationHub, SyncRelayService
from .store import RelayStore

__all__ = [
    "AccessClaims",
    "AuditLogger",
    "AuthManager",
    "InvalidationHub",
    "OIDCVerifierHook",
    "PasskeyVerifierHook",
    "RelayConfig",
    "RelayStore",
    "SlidingWindowRateLimiter",
    "SyncRelayService",
    "create_relay_server",
    "hash_pii",
    "redact_dict",
]
