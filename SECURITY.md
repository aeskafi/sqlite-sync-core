# Security Policy

## Reporting a Vulnerability
Do **not** open a public GitHub Issue for security vulnerabilities, authentication bypasses, signature-verification flaws, or key-storage leaks.

Please report issues privately via the repository's GitHub Security Advisories (Private Vulnerability Reporting) feature, including:
- Affected component (`packages/sync-core`, `packages/legacy-bridge`, `services/sync-relay`, or `apps/sync-sandbox`)
- Reproduction steps and impact assessment
- Any suggested mitigation or patch

## Scope & Priorities
`sqlite-sync-core` prioritizes security above all else:
- Ed25519 proof-of-possession (PoP) device signing and replay protection
- Tenant, user, and device isolation
- Parameterized SQLite queries and safe backup/restore bundles
- Keychain/Secure Enclave storage hygiene (no plaintext secrets or `localStorage` private keys)

## Hardening Notes for Operators
- Enforce TLS 1.3 in production; treat plain HTTP or LAN IP targets in `apps/sync-sandbox` strictly as local/testing setups.
- Rotate signing/auth secrets and revoke compromised `device_id` entries immediately.
- Run secret scanning across full Git history before publishing forks or releases.
