# sqlite-sync-core Reference Sandbox (`apps/sync-sandbox`)

Minimal, self-contained console application exercising `packages/sync-core` and `services/sync-relay` end-to-end with zero external JS/npm dependencies.

## Features
- **Relay Target Loader**: Enter and persist any `http://` or `https://` relay IP/base URL with strict validation (rejects non-HTTP schemes, embedded credentials, query/fragment injection), health check with latency, and explicit TLS warnings for plaintext HTTP / LAN IPs.
- **Multi-Profile Switching**: Switch between `client-a`, `client-b`, or custom profiles—each gets its own SQLite WAL DB and Ed25519 device keypair.
- **Auth & Device Flow**: Sign up, email verification, sign in, rotating refresh tokens, sign out, device PoP enrollment, device listing, and device revocation.
- **CRUD + Search + Tagging**: Instant local SQLite writes + outbox enqueue, soft delete (`is_deleted = 1`), restore, text search, tag filter, and status filter (`Active`, `Pending`, `Conflict`, `Deleted`, `All`).
- **Sync Controls**: Manual **Sync Now**, Auto-Sync toggle (`10s`, `30s`, `5m`, `30m`), Outbox Queue Inspector, Conflict Quarantine Resolver (`keep_local`, `keep_remote`, `merge`), and AES-256-GCM Snapshot Export / Verify & Restore / Client-Seed Push.

## Security Notice
- `SandboxRestrictedKeyStore` stores Ed25519 private keys on disk with `0600` permissions strictly for local sandbox testing. Production apps **must** use OS Keychain / Secure Enclave / Android Keystore.
- Never run plaintext HTTP relays outside loopback or an isolated trusted test LAN.

## Run Locally (Two Terminals)

### 1. Start `sync-relay`
```bash
export SYNC_RELAY_TOKEN_SECRET_HEX="$(openssl rand -hex 32)"
export SYNC_RELAY_DB_PATH="./relay-sandbox.sqlite"
export SYNC_RELAY_HOST="127.0.0.1"
export SYNC_RELAY_PORT="8443"
export SYNC_RELAY_CONFLICT_POLICY="quarantined"
PYTHONPATH=packages/sync-core:services/sync-relay python3 -m sync_relay.server
```

### 2. Start `sync-sandbox`
```bash
SANDBOX_DEFAULT_RELAY_URL="http://127.0.0.1:8443" \
PYTHONPATH=packages/sync-core:apps/sync-sandbox python3 -m sync_sandbox.server
```
Open `http://127.0.0.1:8787` in your browser.
