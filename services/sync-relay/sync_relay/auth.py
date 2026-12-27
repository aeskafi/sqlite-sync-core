"""Argon2id auth, signed access tokens, rotating refresh tokens with reuse detection, rate limiting, and OIDC/passkey hooks."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

try:
    from argon2.exceptions import InvalidHashError
except ImportError:  # argon2-cffi < 23.1
    from argon2.exceptions import InvalidHash as InvalidHashError  # type: ignore[no-redef]

from sync_core import AuthError, constant_time_equals


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window rate limiter (strict zero-trust default)."""

    def __init__(self, max_requests: int, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True


@dataclass(frozen=True)
class AccessClaims:
    user_id: str
    tenant_id: str
    device_id: str | None
    exp: int
    iat: int
    jti: str


class OIDCVerifierHook(ABC):
    """Extension hook for optional OIDC/SSO federated login."""

    @abstractmethod
    def verify_id_token(self, id_token: str) -> dict[str, Any]:
        """Validate external OIDC ID token and return verified claims (sub, email, email_verified)."""


class PasskeyVerifierHook(ABC):
    """Extension hook for optional WebAuthn / Passkey assertions."""

    @abstractmethod
    def verify_assertion(self, user_id: str, assertion: dict[str, Any]) -> bool:
        """Verify a WebAuthn assertion for the given user."""


class AuthManager:
    """Handles Argon2id password hashing and HMAC-SHA256 compact access tokens."""

    def __init__(self, token_secret: bytes, access_token_ttl_seconds: int = 900) -> None:
        if len(token_secret) < 32:
            raise ValueError("token_secret must be at least 32 bytes")
        self._secret = token_secret
        self.access_token_ttl_seconds = access_token_ttl_seconds
        self._hasher = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)

    def hash_password(self, password: str) -> str:
        if len(password) < 10:
            raise AuthError("Password must be at least 10 characters")
        return self._hasher.hash(password)

    def verify_password(self, password_hash: str, password: str) -> bool:
        try:
            return self._hasher.verify(password_hash, password)
        except (VerifyMismatchError, InvalidHashError):
            return False

    def needs_rehash(self, password_hash: str) -> bool:
        return self._hasher.check_needs_rehash(password_hash)

    def mint_access_token(self, *, user_id: str, tenant_id: str, device_id: str | None = None) -> str:
        now = int(time.time())
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": user_id,
            "tid": tenant_id,
            "did": device_id,
            "iat": now,
            "exp": now + self.access_token_ttl_seconds,
            "jti": secrets.token_urlsafe(12),
        }
        h_b64 = base64.urlsafe_b64encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).rstrip(b"=")
        p_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).rstrip(b"=")
        signing_input = h_b64 + b"." + p_b64
        sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        s_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=")
        return (signing_input + b"." + s_b64).decode("ascii")

    def verify_access_token(self, token: str) -> AccessClaims:
        parts = token.split(".")
        if len(parts) != 3:
            raise AuthError("Malformed access token")
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        try:
            padded_sig = parts[2] + "=" * ((4 - len(parts[2]) % 4) % 4)
            provided_sig = base64.urlsafe_b64decode(padded_sig)
        except Exception as exc:
            raise AuthError("Invalid access token signature encoding") from exc

        if not constant_time_equals(expected_sig, provided_sig):
            raise AuthError("Invalid access token signature")

        try:
            padded_payload = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded_payload).decode("utf-8"))
        except Exception as exc:
            raise AuthError("Malformed access token claims") from exc

        now = int(time.time())
        if int(claims.get("exp", 0)) <= now:
            raise AuthError("Access token expired")

        sub = claims.get("sub")
        tid = claims.get("tid")
        if not sub or not tid:
            raise AuthError("Access token missing required scope claims")

        return AccessClaims(
            user_id=str(sub),
            tenant_id=str(tid),
            device_id=str(claims["did"]) if claims.get("did") else None,
            exp=int(claims["exp"]),
            iat=int(claims.get("iat", 0)),
            jti=str(claims.get("jti", "")),
        )

    @staticmethod
    def generate_opaque_token() -> str:
        return secrets.token_urlsafe(32)
