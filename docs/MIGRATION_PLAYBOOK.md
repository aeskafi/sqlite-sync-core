# Legacy Repository Migration Playbook

This playbook defines the non-destructive, reversible path for dropping `sqlite-sync-core` and `legacy-bridge` into an existing repository with zero full-DB overwrites and zero downtime.

## Guiding Principles
1. **Security first**: Enforce tenant/user/device scoping and Ed25519 PoP signing from day one. Never store device private keys in plaintext files or `localStorage`.
2. **Non-destructive**: Never drop or rename legacy tables/columns during rollout. Bridge legacy integer/string PKs to UUIDv7 via `legacy_id_map`.
3. **Instant rollback**: Every stage is gated by `StagedRolloutController` (`OFF` → `SHADOW` → `DUAL_WRITE` → `SYNC_PRIMARY`) with `rollback_all()`.

## Migration Phases

### Phase 0: Pre-Flight & Encrypted Backup
1. Create an online snapshot of the live database using `online_vacuum_backup` and archive an AES-256-GCM encrypted bundle with `export_encrypted_backup`.
2. Verify restore integrity against a temporary path using `restore_encrypted_backup` (`PRAGMA integrity_check;`).
3. Audit every table slated for sync:
   - Identify PII columns (exclude from audit logs).
   - Identify binary blobs (store out-of-band or hash-reference).
   - Confirm tenant ownership column exists or assign a default tenant during backfill.

### Phase 1: Add Sync Schema & `legacy_id_map`
1. Initialize `SyncDatabase(path, auto_migrate=True)` to apply:
   - `PRAGMA journal_mode = WAL;`
   - `PRAGMA foreign_keys = ON;`
   - `PRAGMA busy_timeout = 5000;`
   - `PRAGMA synchronous = NORMAL;`
   - Migration v1 tables: `sync_state`, `sync_outbox`, `sync_conflicts`, `sync_applied_cursors`.
2. Create sync-enabled shadow tables using `build_sync_table_ddl(table_name, extra_columns_sql)` ensuring mandatory columns: `id`, `tenant_id`, `version`, `updated_at`, `updated_by_device_id`, `is_deleted`.
3. Instantiate `LegacyIdMap(db, tenant_id)` to create `legacy_id_map`.

### Phase 2: Wrap DAOs in `OFF` → `SHADOW` Mode
1. Wrap each legacy repository/DAO with `LegacyRepositoryAdapter`.
2. Start with `RolloutMode.SHADOW` and attach an `on_drift` callback.
3. Run `adapter.backfill_record(legacy_id, payload)` in bounded batches to seed `legacy_id_map` and `sync_outbox`.
4. Monitor `on_drift` metrics until drift rate is `0%`.

### Phase 3: Enable `DUAL_WRITE`
1. Switch `rollout.set_table_mode(table, RolloutMode.DUAL_WRITE)`.
2. Legacy remains authoritative for reads; every write/delete writes to legacy **and** atomically writes/enqueues into `sync_core`.
3. Run `SyncClient.sync_once()` (push + pull) on a configurable heartbeat (e.g., 5–30 minutes) plus optional `/v1/sync/events` SSE invalidation.
4. Confirm:
   - Zero `FAILED` entries accumulating in `sync_outbox` (`outbox.diagnostics()`).
   - `unresolved_conflicts == 0` or conflict UI/triage handles `quarantined` rows.
   - No pulled changes are re-enqueued into `sync_outbox`.

### Phase 4: Cut Over to `SYNC_PRIMARY`
1. Switch `rollout.set_table_mode(table, RolloutMode.SYNC_PRIMARY, allow_legacy_fallback=True)`.
2. Reads come from sync-enabled tables first, falling back to legacy only if absent.
3. Once soak period completes with zero fallback hits, set `allow_legacy_fallback=False`.

### Phase 5: Disaster Recovery Drill (Client-Seed Recovery)
If the self-hosted `sync-relay` host or domain is wiped or migrated:
1. Deploy a fresh `sync-relay` instance with a new `SYNC_RELAY_TOKEN_SECRET_HEX`.
2. Users re-authenticate and re-enroll their device Ed25519 public key.
3. On the surviving authoritative client, run `build_client_seed_push(db, tenant_id=..., device_id=..., tables=[...])` and push the batch over a signed `POST /v1/sync/push`.
4. All other devices pull deltas from cursor `'0'` cleanly without file overwrites.

## Rollback Checklist
- Immediate: Call `rollout.rollback_all()` (reverts all tables to `RolloutMode.OFF`).
- Data safety: Legacy tables were never altered; `sync_outbox` and `legacy_id_map` remain intact for forensic inspection and later retry.
