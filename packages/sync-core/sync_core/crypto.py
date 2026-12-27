"""Ed25519 Proof-of-Possession (PoP) signer, verifier, and Keychain storage interface."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from .errors import SignatureError


def sha256_hex(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def constant_time_equals(a: str | bytes, b: str | bytes) -> bool:
    """Compare two secrets or digests in constant time."""
    if isinstance(a, str):
        a = a.encode("utf-8")
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hmac.compare_digest(a, b)


def build_signing_payload(
    method: str,
    path_and_query: str,
    timestamp: str,
    nonce: str,
    content_sha256: str,
) -> bytes:
    """Build the canonical signing string per the sqlite-sync-core PoP contract.

    METHOD + "\\n" + PATH_AND_QUERY + "\\n" + X-Timestamp + "\\n" + X-Nonce + "\\n" + X-Content-Sha256
    """
    canonical = (
        f"{method.upper()}\n"
        f"{path_and_query}\n"
        f"{timestamp}\n"
        f"{nonce}\n"
        f"{content_sha256}"
    )
    return canonical.encode("utf-8")


class KeyStore(ABC):
    """Abstract interface for OS Keychain / Secure Enclave / Protected Storage.

    Never persist Ed25519 private keys in localStorage or plaintext files.
    """

    @abstractmethod
    def save_private_key(self, device_id: str, raw_private_bytes: bytes) -> None:
        """Persist raw 32-byte Ed25519 private key in platform secure storage."""

    @abstractmethod
    def load_private_key(self, device_id: str) -> bytes | None:
        """Load raw 32-byte Ed25519 private key, or None if absent."""

    @abstractmethod
    def delete_private_key(self, device_id: str) -> None:
        """Remove a device private key from secure storage."""


class InMemoryKeyStore(KeyStore):
    """Ephemeral in-memory KeyStore for tests and non-persistent workers."""

    def __init__(self) -> None:
        self._store: dict[str, bytearray] = {}

    def save_private_key(self, device_id: str, raw_private_bytes: bytes) -> None:
        self._store[device_id] = bytearray(raw_private_bytes)

    def load_private_key(self, device_id: str) -> bytes | None:
        buf = self._store.get(device_id)
        return bytes(buf) if buf is not None else None

    def delete_private_key(self, device_id: str) -> None:
        buf = self._store.pop(device_id, None)
        if buf is not None:
            for i in range(len(buf)):
                buf[i] = 0


@dataclass(frozen=True)
class SignedHeaders:
    headers: dict[str, str]
    signing_payload: bytes


class DeviceSigner:
    """Ed25519 Proof-of-Possession signer bound to a device identity."""

    def __init__(self, device_id: str, private_key: Ed25519PrivateKey) -> None:
        self.device_id = device_id
        self._private_key = private_key

    @classmethod
    def enroll(cls, device_id: str, key_store: KeyStore) -> tuple["DeviceSigner", str]:
        """Generate a new Ed25519 keypair, store private key in KeyStore, return (signer, public_key_b64)."""
        private_key = Ed25519PrivateKey.generate()
        raw_priv = private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        key_store.save_private_key(device_id, raw_priv)
        signer = cls(device_id=device_id, private_key=private_key)
        return signer, signer.public_key_b64

    @classmethod
    def load(cls, device_id: str, key_store: KeyStore) -> "DeviceSigner":
        """Load an enrolled device key from the platform KeyStore."""
        raw_priv = key_store.load_private_key(device_id)
        if raw_priv is None:
            raise SignatureError(f"No private key found in KeyStore for device {device_id!r}")
        private_key = Ed25519PrivateKey.from_private_bytes(raw_priv)
        return cls(device_id=device_id, private_key=private_key)

    @property
    def public_key_b64(self) -> str:
        raw_pub = self._private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return base64.b64encode(raw_pub).decode("ascii")

    def sign_request(
        self,
        *,
        access_token: str,
        tenant_id: str,
        method: str,
        path_and_query: str,
        body: bytes = b"",
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> SignedHeaders:
        """Produce all required PoP headers for /v1/sync/* requests."""
        ts = timestamp if timestamp is not None else str(int(time.time()))
        nc = nonce if nonce is not None else secrets.token_urlsafe(24)
        content_hash = sha256_hex(body)
        payload = build_signing_payload(method, path_and_query, ts, nc, content_hash)
        sig_bytes = self._private_key.sign(payload)
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
        headers = {
            "Authorization": f"Bearer {access_token}",
            "X-Tenant-Id": tenant_id,
            "X-Device-Id": self.device_id,
            "X-Timestamp": ts,
            "X-Nonce": nc,
            "X-Content-Sha256": content_hash,
            "X-Signature": sig_b64,
        }
        return SignedHeaders(headers=headers, signing_payload=payload)


def verify_ed25519_signature(
    *,
    public_key_b64: str,
    signature_b64: str,
    method: str,
    path_and_query: str,
    timestamp: str,
    nonce: str,
    body: bytes,
    claimed_content_sha256: str,
) -> bool:
    """Verify body SHA-256 and Ed25519 signature over the canonical signing payload."""
    actual_sha256 = sha256_hex(body)
    if not constant_time_equals(actual_sha256, claimed_content_sha256.lower()):
        raise SignatureError("X-Content-Sha256 does not match request body digest")

    try:
        raw_pub = base64.b64decode(public_key_b64, validate=True)
        raw_sig = base64.b64decode(signature_b64, validate=True)
        public_key = Ed25519PublicKey.from_public_bytes(raw_pub)
    except Exception as exc:
        raise SignatureError("Malformed Ed25519 public key or signature encoding") from exc

    payload = build_signing_payload(method, path_and_query, timestamp, nonce, actual_sha256)
    try:
        public_key.verify(raw_sig, payload)
    except InvalidSignature as exc:
        raise SignatureError("Invalid Ed25519 proof-of-possession signature") from exc
    return True
