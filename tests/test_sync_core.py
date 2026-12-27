"""Unit tests for packages/sync-core."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sync_core import (
    BackupError,
    DeviceSigner,
    InMemoryKeyStore,
    OutboxManager,
    SchemaValidationError,
    SignatureError,
    SyncDatabase,
    SyncScope,
    build_sync_table_ddl,
    export_encrypted_backup,
    generate_backup_key,
    resolve_conflict,
    restore_encrypted_backup,
    uuidv7,
    validate_app_table_schema,
    verify_ed25519_signature,
)


def _create_notes_table(db: SyncDatabase) -> None:
    ddl = build_sync_table_ddl("notes", ["title TEXT NOT NULL", "body TEXT NOT NULL"])
    db.conn.executescript(ddl)


class TestSyncCore(unittest.TestCase):
    def test_pragmas_and_migration_v1(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "app.sqlite"
            with SyncDatabase(db_path) as db:
                self.assertEqual(db.schema_version, 1)
                self.assertEqual(db.query_one("PRAGMA journal_mode;")[0].lower(), "wal")
                self.assertEqual(int(db.query_one("PRAGMA foreign_keys;")[0]), 1)
                self.assertEqual(int(db.query_one("PRAGMA busy_timeout;")[0]), 5000)
                self.assertEqual(int(db.query_one("PRAGMA synchronous;")[0]), 1)  # NORMAL

                tables = {
                    r[0]
                    for r in db.query_all(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                for expected in (
                    "sync_state",
                    "sync_outbox",
                    "sync_conflicts",
                    "sync_applied_cursors",
                ):
                    self.assertIn(expected, tables)

                indexes = {
                    r[0]
                    for r in db.query_all(
                        "SELECT name FROM sqlite_master WHERE type='index'"
                    )
                }
                self.assertIn("idx_sync_outbox_status_created", indexes)
                self.assertIn("idx_sync_conflicts_resolved_detected", indexes)

    def test_app_table_schema_validation(self) -> None:
        with SyncDatabase(":memory:") as db:
            db.execute("CREATE TABLE bad_notes (id TEXT PRIMARY KEY, title TEXT)")
            with self.assertRaises(SchemaValidationError):
                validate_app_table_schema(db.conn, "bad_notes")

            _create_notes_table(db)
            cols = validate_app_table_schema(db.conn, "notes")
            self.assertIn("updated_by_device_id", cols)
            self.assertIn("is_deleted", cols)

    def test_offline_edits_and_outbox_retry_resume(self) -> None:
        scope = SyncScope(tenant_id="t1", user_id="u1", device_id="dev-1")
        with SyncDatabase(":memory:") as db:
            _create_notes_table(db)
            outbox = OutboxManager(db, scope, allowed_tables=["notes"], max_retries=3)

            row_id = uuidv7()
            outbox.write_and_enqueue(
                table_name="notes",
                row_id=row_id,
                operation="INSERT",
                payload={"title": "Offline", "body": "Draft 1"},
            )
            claimed1 = outbox.claim_batch(limit=10)
            self.assertIsNotNone(claimed1)
            batch_id_1, entries_1 = claimed1
            self.assertEqual(len(entries_1), 1)
            self.assertEqual(entries_1[0].attempt_count, 1)

            # Simulate transport failure -> FAILED -> retry with new claim
            outbox.mark_batch_failed(batch_id_1, "network timeout")
            row = db.query_one("SELECT status, attempt_count FROM sync_outbox WHERE op_id = ?", (entries_1[0].op_id,))
            self.assertEqual(row["status"], "FAILED")
            self.assertEqual(row["attempt_count"], 1)

            claimed2 = outbox.claim_batch(limit=10)
            self.assertIsNotNone(claimed2)
            batch_id_2, entries_2 = claimed2
            self.assertEqual(entries_2[0].op_id, entries_1[0].op_id)
            self.assertEqual(entries_2[0].attempt_count, 2)

            # Simulate crash while IN_FLIGHT -> resume keeps same batch_id!
            claimed3 = outbox.claim_batch(limit=10)
            self.assertIsNotNone(claimed3)
            batch_id_3, entries_3 = claimed3
            self.assertEqual(batch_id_3, batch_id_2)
            self.assertEqual(entries_3[0].attempt_count, 3)

            outbox.apply_push_response(
                {
                    "batch_id": batch_id_3,
                    "idempotent_replay": False,
                    "server_cursor": "1",
                    "accepted_op_ids": [entries_3[0].op_id],
                    "conflicts": [],
                    "rejected": [],
                }
            )
            diag = outbox.diagnostics()
            self.assertEqual(diag["outbox_counts"].get("ACKED"), 1)
            self.assertEqual(diag["last_pushed_batch_id"], batch_id_3)

    def test_pull_atomicity_and_no_re_enqueue(self) -> None:
        scope = SyncScope(tenant_id="t1", user_id="u1", device_id="dev-1")
        with SyncDatabase(":memory:") as db:
            _create_notes_table(db)
            outbox = OutboxManager(db, scope, allowed_tables=["notes"])

            row_id = uuidv7()
            pull_resp = {
                "from_cursor": "0",
                "next_cursor": "5",
                "has_more": False,
                "changes": [
                    {
                        "change_id": "chg-1",
                        "table_name": "notes",
                        "row_id": row_id,
                        "operation": "INSERT",
                        "version": 1,
                        "origin_device_id": "dev-2",
                        "updated_at": "2026-12-27T10:00:00.000Z",
                        "payload": {"title": "Remote", "body": "Hello"},
                    }
                ],
            }

            # Simulate failure before commit -> neither row nor cursor should advance
            def _boom(_conn: object) -> None:
                raise RuntimeError("simulated disk error")

            with self.assertRaises(RuntimeError):
                outbox.apply_pull_response(pull_resp, on_before_commit=_boom)

            self.assertEqual(outbox.get_last_pulled_cursor(), "0")
            self.assertIsNone(db.query_one("SELECT id FROM notes WHERE id = ?", (row_id,)))

            # Now succeed -> row applied, cursor advanced, ZERO rows in sync_outbox
            applied = outbox.apply_pull_response(pull_resp)
            self.assertEqual(applied, 1)
            self.assertEqual(outbox.get_last_pulled_cursor(), "5")
            self.assertEqual(db.query_one("SELECT title FROM notes WHERE id = ?", (row_id,))["title"], "Remote")
            self.assertEqual(db.query_one("SELECT COUNT(*) FROM sync_outbox")[0], 0)

            # Re-applying the same change_id is deduplicated by sync_applied_cursors
            applied_again = outbox.apply_pull_response(pull_resp)
            self.assertEqual(applied_again, 0)

    def test_ed25519_signing_and_tamper_rejection(self) -> None:
        ks = InMemoryKeyStore()
        signer, pub_b64 = DeviceSigner.enroll("dev-1", ks)
        loaded = DeviceSigner.load("dev-1", ks)
        self.assertEqual(loaded.public_key_b64, pub_b64)

        body = b'{"hello":"world"}'
        signed = loaded.sign_request(
            access_token="tok",
            tenant_id="t1",
            method="POST",
            path_and_query="/v1/sync/push",
            body=body,
            timestamp="1700000000",
            nonce="nonce-123",
        )
        self.assertTrue(
            verify_ed25519_signature(
                public_key_b64=pub_b64,
                signature_b64=signed.headers["X-Signature"],
                method="POST",
                path_and_query="/v1/sync/push",
                timestamp="1700000000",
                nonce="nonce-123",
                body=body,
                claimed_content_sha256=signed.headers["X-Content-Sha256"],
            )
        )

        # Body tampered -> rejected
        with self.assertRaises(SignatureError):
            verify_ed25519_signature(
                public_key_b64=pub_b64,
                signature_b64=signed.headers["X-Signature"],
                method="POST",
                path_and_query="/v1/sync/push",
                timestamp="1700000000",
                nonce="nonce-123",
                body=b'{"hello":"EVIL"}',
                claimed_content_sha256=signed.headers["X-Content-Sha256"],
            )

        # Query string tampered -> rejected
        with self.assertRaises(SignatureError):
            verify_ed25519_signature(
                public_key_b64=pub_b64,
                signature_b64=signed.headers["X-Signature"],
                method="POST",
                path_and_query="/v1/sync/push?evil=1",
                timestamp="1700000000",
                nonce="nonce-123",
                body=body,
                claimed_content_sha256=signed.headers["X-Content-Sha256"],
            )

    def test_conflict_policies(self) -> None:
        r1 = resolve_conflict(
            "server_wins",
            local_payload={"title": "L"},
            remote_payload={"title": "R"},
            local_timestamp="2026-12-27T12:00:00Z",
            remote_timestamp="2026-12-27T11:00:00Z",
        )
        self.assertTrue(r1.resolved)
        self.assertEqual(r1.merged_payload, {"title": "R"})

        r2 = resolve_conflict(
            "lww_field",
            local_payload={"title": "Newer"},
            remote_payload={"title": "Older", "body": "Keep"},
            local_timestamp="2026-12-27T12:00:00Z",
            remote_timestamp="2026-12-27T11:00:00Z",
        )
        self.assertTrue(r2.resolved)
        self.assertEqual(r2.merged_payload, {"title": "Newer", "body": "Keep"})

        r3 = resolve_conflict(
            "quarantined",
            local_payload={"title": "L"},
            remote_payload={"title": "R"},
            local_timestamp="2026-12-27T12:00:00Z",
            remote_timestamp="2026-12-27T11:00:00Z",
        )
        self.assertFalse(r3.resolved)
        self.assertIsNone(r3.merged_payload)

    def test_encrypted_backup_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            src_path = Path(tmpdir) / "live.sqlite"
            bundle_path = Path(tmpdir) / "backup.bundle.json"
            restore_path = Path(tmpdir) / "restored.sqlite"
            key = generate_backup_key()
            scope = SyncScope(tenant_id="tenant-a", user_id="u1", device_id="dev-1")

            with SyncDatabase(src_path) as db:
                _create_notes_table(db)
                outbox = OutboxManager(db, scope, allowed_tables=["notes"])
                rid = uuidv7()
                outbox.write_and_enqueue(
                    table_name="notes",
                    row_id=rid,
                    operation="INSERT",
                    payload={"title": "Secret", "body": "Encrypted payload"},
                )
                meta = export_encrypted_backup(
                    db,
                    output_path=bundle_path,
                    key=key,
                    tenant_id="tenant-a",
                    user_id="u1",
                    device_id="dev-1",
                )
                self.assertEqual(meta["tenant_id"], "tenant-a")

            # Wrong key fails closed
            with self.assertRaises(BackupError):
                restore_encrypted_backup(
                    bundle_path=bundle_path,
                    restore_path=restore_path,
                    key=generate_backup_key(),
                    expected_tenant_id="tenant-a",
                )

            # Wrong tenant fails closed
            with self.assertRaises(BackupError):
                restore_encrypted_backup(
                    bundle_path=bundle_path,
                    restore_path=restore_path,
                    key=key,
                    expected_tenant_id="tenant-b",
                )

            # Valid restore succeeds and preserves rows
            restore_encrypted_backup(
                bundle_path=bundle_path,
                restore_path=restore_path,
                key=key,
                expected_tenant_id="tenant-a",
            )
            with SyncDatabase(restore_path) as restored:
                row = restored.query_one("SELECT title, body FROM notes WHERE id = ?", (rid,))
                self.assertEqual(row["title"], "Secret")
                self.assertEqual(row["body"], "Encrypted payload")

            # Tampered bundle fails checksum
            bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
            bundle["ciphertext_b64"] = "AAAA" + bundle["ciphertext_b64"][4:]
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            with self.assertRaises(BackupError):
                restore_encrypted_backup(
                    bundle_path=bundle_path,
                    restore_path=Path(tmpdir) / "restored2.sqlite",
                    key=key,
                )


if __name__ == "__main__":
    unittest.main()
