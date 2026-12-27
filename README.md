# sqlite-sync-core

Security-first, local-first multi-platform SQLite database & delta-sync core, self-hosted zero-trust relay (`services/sync-relay`), non-destructive legacy adapter (`packages/legacy-bridge`), and self-contained sandbox console (`apps/sync-sandbox`).

**Topics:** `sqlite` · `local-first` · `offline-sync` · `sync-engine` · `ed25519` · `self-hosted` · `end-to-end-security` · `outbox-pattern` · `python` · `database-sync` · `disaster-recovery` · `aes-256-gcm`

## Priority Order
1. **Security first**: Zero-trust defaults, fail-closed auth, Argon2id, rotating refresh tokens with reuse detection, Ed25519 proof-of-possession (PoP) device signing, strict tenant/user/device scoping, parameterized queries, constant-time secret comparison, AES-256-GCM encrypted backups, PII-redacted audit logs.
2. **Speed second**: SQLite WAL mode, prepared/parameterized statements, batched delta push/pull, idempotent outbox, optional SSE cursor invalidations + configurable polling heartbeat (5–30 min), zero full-DB overwrites during normal sync.
3. **UI/UX last**: Headless core exposing minimal diagnostic hooks (`OutboxManager.diagnostics()`).

## Repository Layout
- [`packages/sync-core/`](packages/sync-core/) — Schema & Migration v1, WAL DB wrapper, Ed25519 PoP signer & `KeyStore` interface, conflict policies (`server_wins`, `lww_field`, `quarantined`), idempotent outbox & atomic pull applicator, online `VACUUM INTO` + AES-256-GCM backup/restore, `SyncClient`.
- [`packages/legacy-bridge/`](packages/legacy-bridge/) — `legacy_id_map` bidirectional PK bridge, `StagedRolloutController` (`OFF`, `SHADOW`, `DUAL_WRITE`, `SYNC_PRIMARY`), `LegacyRepositoryAdapter`.
- [`services/sync-relay/`](services/sync-relay/) — Self-hosted HTTP/1.1 API server (`/v1/auth/*`, `/v1/devices/*`, `/v1/sync/push`, `/v1/sync/pull`, `/v1/sync/events`, `/healthz`), PII-redacted audit log, Dockerfile, Compose, and hardened systemd unit.
- [`apps/sync-sandbox/`](apps/sync-sandbox/) — Minimal, self-contained multi-profile reference console app (zero external JS/npm dependencies) with custom relay IP/URL loader, auth & device flow, CRUD/search/tags, manual/auto sync, outbox inspector, conflict quarantine resolver, and encrypted snapshots. See [`apps/sync-sandbox/README.md`](apps/sync-sandbox/README.md).
- [`docs/MIGRATION_PLAYBOOK.md`](docs/MIGRATION_PLAYBOOK.md) — Step-by-step non-destructive migration guide and disaster-recovery drill.
- [`prompts/LEGACY_MIGRATION_PROMPT.md`](prompts/LEGACY_MIGRATION_PROMPT.md) — Reusable engineering prompt for migrating legacy repositories onto `sqlite-sync-core`.
- [`SECURITY.md`](SECURITY.md) — Vulnerability reporting policy and operator hardening notes.
- [`LICENSE`](LICENSE) — MIT License.
- [`tests/`](tests/) — Unit, live HTTP integration, and E2E security test suite (`tests/e2e/`).

## 3-Minute Quickstart (`apps/sync-sandbox`)
1. **Start `sync-relay`** (Terminal 1):
   ```bash
   export SYNC_RELAY_TOKEN_SECRET_HEX="$(openssl rand -hex 32)"
   export SYNC_RELAY_CONFLICT_POLICY="quarantined"
   PYTHONPATH=packages/sync-core:services/sync-relay python3 -m sync_relay.server
   ```
2. **Start the Sandbox Console** (Terminal 2):
   ```bash
   SANDBOX_DEFAULT_RELAY_URL="http://127.0.0.1:8443" \
   PYTHONPATH=packages/sync-core:apps/sync-sandbox python3 -m sync_sandbox.server
   ```
3. **Open** `http://127.0.0.1:8787` — sign up, verify email, sign in on `client-a` and `client-b`, create/tag items, sync, and test conflict quarantine & encrypted snapshot restore.

## Laptop + Mobile Testing & Seeding Guide

> **Security Warning:** Plain HTTP (`http://<LAN_IP>:...`) is intended **only** for isolated local lab testing. On untrusted Wi-Fi or production networks, wrap `sync-relay` behind **HTTPS / TLS 1.3** (e.g., Caddy/Nginx reverse proxy) or an encrypted overlay network (**Tailscale** / **WireGuard**).

### 1. Start `sync-relay` and `apps/sync-sandbox` on Your Laptop
Find your laptop's LAN IP:
```bash
# Linux
hostname -I | awk '{print $1}'

# macOS
ipconfig getifaddr en0
```

Start `sync-relay` listening on your LAN interface (replace `192.168.1.50` or use `0.0.0.0` only on a trusted lab LAN):
```bash
export SYNC_RELAY_TOKEN_SECRET_HEX="$(openssl rand -hex 32)"
export SYNC_RELAY_DB_PATH="./relay-lan.sqlite"
export SYNC_RELAY_HOST="0.0.0.0"
export SYNC_RELAY_PORT="8443"
export SYNC_RELAY_CONFLICT_POLICY="quarantined"
PYTHONPATH=packages/sync-core:services/sync-relay python3 -m sync_relay.server
```

Start `apps/sync-sandbox` (bind `127.0.0.1` for laptop-only browser access, or bind your LAN IP on a trusted lab network so your phone can open the sandbox UI too):
```bash
SANDBOX_HOST="127.0.0.1" \
SANDBOX_PORT="8787" \
SANDBOX_DEFAULT_RELAY_URL="http://192.168.1.50:8443" \
PYTHONPATH=packages/sync-core:apps/sync-sandbox python3 -m sync_sandbox.server
```

### 2. Connect Your Mobile Device / Second Client
- **Relay URL validation**: Enter `http://192.168.1.50:8443` (or your HTTPS reverse-proxy / Tailscale URL `https://relay.tailnet.ts.net`) in the **Relay Target Loader** and click **Set** → **Health**.
- Plain HTTP on a LAN IP triggers an explicit **TLS WARNING** banner in the sandbox UI and rejects unsafe schemes, embedded credentials, paths, or query strings.
- Prefer **Tailscale / WireGuard** or an **HTTPS reverse proxy** for cross-network or ongoing mobile testing.

### 3. Sign Up, Enroll Device & Seed Test Records
1. In **Auth & Device PoP** (profile `client-a`), enter `tenant_id`, email, and password (10+ chars). Click **Sign Up**, then **Verify** (the verification token auto-populates in sandbox mode), then **Sign In** (auto-enrolls an Ed25519 device keypair).
2. Use **Create / Edit Item** to seed test records:
   - Create 2–3 items with comma-separated tags (e.g., `mobile, field-test`).
   - Edit a record, soft-delete it (`is_deleted = 1`), filter by **Deleted**, and click **Restore**.
   - Click **Sync Now** and inspect cursor & latency metrics in the header.
3. Switch to profile **`client-b`** (or open the mobile client), point it at the same relay URL, sign in with the same email/password, click **Sync Now**, and verify all seeded records pull down cleanly.

### 4. Test Offline Mode, Conflicts & Encrypted Snapshots
- **Offline catch-up**: Disconnect Wi-Fi or stop `sync-relay`, edit/tag items locally (badge turns `Offline`, items show `PENDING` in **Outbox Queue**), reconnect, and click **Sync Now** (or toggle **Auto: ON** with `10s` / `30s` / `5m` / `30m`).
- **Conflict quarantine**: Edit the same item on `client-a` and sync; edit it concurrently on `client-b` before pulling and sync. `client-b` flags `Conflict` with both `local` and `remote` payloads preserved under the **Conflicts** tab—resolve via **Keep Local**, **Keep Remote**, or **Merge**.
- **Encrypted snapshot backup & DR**: Click **Export AES-256-GCM**, verify integrity with **Verify & Restore Bundle**, and test **Push Client Seed** against a freshly wiped relay instance.

## Running Tests
```bash
# Full suite: unit, live relay integration, and E2E security scenarios
PYTHONPATH=packages/sync-core:packages/legacy-bridge:services/sync-relay:apps/sync-sandbox python3 -m unittest discover -s tests -v

# E2E & security suite only (CI-ready)
PYTHONPATH=packages/sync-core:packages/legacy-bridge:services/sync-relay:apps/sync-sandbox python3 -m unittest discover -s tests/e2e -v
```
