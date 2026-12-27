# Legacy Repository Migration Prompt

Copy and paste this prompt when migrating an existing repository onto `sqlite-sync-core`:

---

You are a Principal Security & Distributed Systems Engineer. Migrate the target legacy repository to `sqlite-sync-core` using `packages/legacy-bridge` and `services/sync-relay` **non-destructively**.

## Hard Constraints
1. **Zero destructive schema changes**: Do not drop, rename, or alter existing legacy tables/PKs. Use `legacy_id_map` to map legacy IDs to UUIDv7 sync IDs.
2. **Security first**:
   - Fail closed on missing auth or tenant claims.
   - Use Ed25519 PoP device signing (`DeviceSigner` + OS Keychain/Secure Enclave `KeyStore`). Never persist private keys in plaintext files or `localStorage`.
   - Use parameterized SQL only. Validate dynamic table/column names with `validate_identifier`.
   - Ensure audit logs redact PII and payloads (`redact_dict`).
3. **Sync invariants**:
   - Enforce WAL mode, foreign keys, `busy_timeout = 5000`, `synchronous = NORMAL`.
   - Local writes use `outbox.write_and_enqueue(...)` inside one atomic transaction.
   - Pulled batches use `outbox.apply_pull_response(...)` in one atomic transaction; **never** re-enqueue pulled rows into `sync_outbox`; advance `last_pulled_cursor` only after commit.
4. **Reversible rollout**: Wrap every legacy DAO in `LegacyRepositoryAdapter` with `StagedRolloutController`: `OFF` → `SHADOW` → `DUAL_WRITE` → `SYNC_PRIMARY`.

## Required Deliverables
1. Inventory of legacy tables, primary keys, PII columns, and conflict policy (`server_wins`, `lww_field`, or `quarantined`) per table.
2. Sync-enabled table DDL via `build_sync_table_ddl(...)` (including `id`, `tenant_id`, `version`, `updated_at`, `updated_by_device_id`, `is_deleted`).
3. `LegacyRepositoryAdapter` wrappers wired behind feature flags / `StagedRolloutController`.
4. Idempotent backfill script using `adapter.backfill_record(...)`.
5. Automated verification covering:
   - Offline edits & outbox retries
   - Duplicate `batch_id` idempotent replay
   - Optimistic concurrency version conflicts
   - Signature replay/tampering rejection
   - Cross-tenant isolation
   - Online encrypted backup & disaster-recovery restore
