"""Security helpers for apps/sync-sandbox: strict relay URL validation and safe logging."""

from __future__ import annotations

import ipaddress
import os
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from sync_core import KeyStore

ALLOWED_SCHEMES = frozenset({"http", "https"})


class RelayURLError(ValueError):
    """Raised when a user-supplied relay URL violates security constraints."""


@dataclass(frozen=True)
class ValidatedRelayTarget:
    normalized_url: str
    scheme: str
    host: str
    port: int | None
    is_plaintext_http: bool
    is_loopback: bool
    is_private_lan: bool
    warnings: tuple[str, ...]


def validate_relay_url(raw_url: str) -> ValidatedRelayTarget:
    """Strictly validate a user-supplied relay IP or base URL.

    Rules:
    - Only `http` and `https` schemes allowed (rejects `file://`, `ftp://`, `javascript:`, etc.).
    - Rejects embedded userinfo (`user:pass@host`), query strings, fragments, and control chars.
    - Emits explicit TLS warnings for plain HTTP and LAN/non-loopback HTTP targets.
    """
    if not isinstance(raw_url, str):
        raise RelayURLError("Relay URL must be a string")
    cleaned = raw_url.strip()
    if not cleaned:
        raise RelayURLError("Relay URL cannot be empty")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise RelayURLError("Relay URL contains invalid control characters")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise RelayURLError(f"Unsupported relay URL scheme {scheme!r}; only http and https are allowed")
    if not parsed.hostname:
        raise RelayURLError("Relay URL must include a valid host or IP address")
    if parsed.username or parsed.password:
        raise RelayURLError("Relay URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise RelayURLError("Relay URL must be a base URL without query string or fragment")
    if parsed.path not in ("", "/"):
        raise RelayURLError("Relay URL must be a base origin (no path prefix)")

    host = parsed.hostname
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise RelayURLError(f"Invalid relay port: {port}")

    is_loopback = host.lower() == "localhost"
    is_private_lan = False
    try:
        ip_obj = ipaddress.ip_address(host)
        is_loopback = ip_obj.is_loopback
        is_private_lan = ip_obj.is_private and not ip_obj.is_loopback
    except ValueError:
        # Hostname, not literal IP
        pass

    is_plaintext = scheme == "http"
    warnings: list[str] = []
    if is_plaintext and is_loopback:
        warnings.append("Using plaintext HTTP on loopback (acceptable for local sandbox testing only).")
    elif is_plaintext and is_private_lan:
        warnings.append(
            "TLS WARNING: Plaintext HTTP to a LAN IP exposes Bearer tokens and PoP metadata in transit. Use HTTPS outside trusted lab networks."
        )
    elif is_plaintext:
        warnings.append(
            "TLS WARNING: Plaintext HTTP to a non-local host is insecure. Switch to https:// in production."
        )

    host_fmt = f"[{host}]" if ":" in host else host
    port_fmt = f":{port}" if port is not None else ""
    normalized = f"{scheme}://{host_fmt}{port_fmt}"

    return ValidatedRelayTarget(
        normalized_url=normalized,
        scheme=scheme,
        host=host,
        port=port,
        is_plaintext_http=is_plaintext,
        is_loopback=is_loopback,
        is_private_lan=is_private_lan,
        warnings=tuple(warnings),
    )


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Strip sensitive auth/signature headers before logging."""
    redacted: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in ("authorization", "x-signature", "cookie", "set-cookie"):
            redacted[k] = "[REDACTED]"
        else:
            redacted[k] = v
    return redacted


class SandboxRestrictedKeyStore(KeyStore):
    """Sandbox-only KeyStore persisting Ed25519 keys with 0600 POSIX permissions.

    NOTE: Production apps MUST replace this with OS Keychain / Secure Enclave / Android Keystore.
    """

    def __init__(self, key_dir: str | Path) -> None:
        self.key_dir = Path(key_dir)
        self.key_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.key_dir, 0o700)
        except OSError:
            pass

    def _path(self, device_id: str) -> Path:
        safe = "".join(c for c in device_id if c.isalnum() or c in ("-", "_"))
        if not safe:
            raise ValueError("Invalid device_id for key storage")
        return self.key_dir / f"{safe}.ed25519"

    def save_private_key(self, device_id: str, raw_private_bytes: bytes) -> None:
        p = self._path(device_id)
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, raw_private_bytes)
        finally:
            os.close(fd)

    def load_private_key(self, device_id: str) -> bytes | None:
        p = self._path(device_id)
        if not p.exists():
            return None
        return p.read_bytes()

    def delete_private_key(self, device_id: str) -> None:
        p = self._path(device_id)
        if p.exists():
            # Best-effort overwrite before unlink
            size = p.stat().st_size
            p.write_bytes(b"\x00" * size)
            p.unlink()
