"""Unit tests for packages/legacy-bridge."""

from __future__ import annotations

import unittest
from typing import Any

from legacy_bridge import (
    LegacyIdMap,
    LegacyRepositoryAdapter,
    RolloutConfig,
    RolloutMode,
    StagedRolloutController,
)
from sync_core import OutboxManager, SyncDatabase, SyncScope, build_sync_table_ddl


class InMemoryLegacyNotesDAO:
    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}

    def get_by_id(self, legacy_id: str | int) -> dict[str, Any] | None:
        return self.rows.get(str(legacy_id))

    def upsert(self, legacy_id: str | int, payload: dict[str, Any]) -> None:
        self.rows[str(legacy_id)] = dict(payload)

    def delete(self, legacy_id: str | int) -> None:
        self.rows.pop(str(legacy_id), None)


class TestLegacyBridge(unittest.TestCase):
    def test_id_map_bidirectional_and_idempotent(self) -> None:
        with SyncDatabase(":memory:") as db:
            id_map = LegacyIdMap(db, tenant_id="t1")
            s1 = id_map.get_or_create_sync_id("notes", 42)
            s2 = id_map.get_or_create_sync_id("notes", "42")
            self.assertEqual(s1, s2)
            self.assertEqual(id_map.resolve_sync_id("notes", 42), s1)
            self.assertEqual(id_map.resolve_legacy_id("notes", s1), "42")

            bulk = id_map.bulk_register("notes", [42, 43, 44])
            self.assertEqual(bulk["42"], s1)
            self.assertNotEqual(bulk["43"], bulk["44"])

    def test_staged_rollout_and_rollback(self) -> None:
        drift_events: list[tuple[str, str]] = []

        def on_drift(table: str, lid: str, _leg: object, _sync: object) -> None:
            drift_events.append((table, lid))

        with SyncDatabase(":memory:") as db:
            db.conn.executescript(
                build_sync_table_ddl("notes", ["title TEXT", "body TEXT"])
            )
            scope = SyncScope(tenant_id="t1", user_id="u1", device_id="dev-1")
            outbox = OutboxManager(db, scope, allowed_tables=["notes"])
            id_map = LegacyIdMap(db, tenant_id="t1")
            legacy = InMemoryLegacyNotesDAO()
            rollout = StagedRolloutController(RolloutConfig(mode=RolloutMode.OFF, on_drift=on_drift))
            adapter = LegacyRepositoryAdapter(
                table_name="notes",
                legacy_dao=legacy,
                outbox=outbox,
                id_map=id_map,
                rollout=rollout,
            )

            # OFF: writes only legacy
            self.assertIsNone(adapter.upsert(1, {"title": "LegacyOnly", "body": "a"}, is_new=True))
            self.assertEqual(db.query_one("SELECT COUNT(*) FROM sync_outbox")[0], 0)

            # Backfill + SHADOW drift check
            sync_id_1 = adapter.backfill_record(1, {"title": "Mismatch", "body": "a"})
            rollout.set_table_mode("notes", RolloutMode.SHADOW)
            got = adapter.get_by_legacy_id(1)
            self.assertEqual(got["title"], "LegacyOnly")
            self.assertEqual(drift_events, [("notes", "1")])

            # DUAL_WRITE writes both legacy and sync-core outbox
            rollout.set_table_mode("notes", RolloutMode.DUAL_WRITE)
            sync_id_2 = adapter.upsert(2, {"title": "Dual", "body": "b"}, is_new=True)
            self.assertIsNotNone(sync_id_2)
            self.assertEqual(legacy.get_by_id(2)["title"], "Dual")
            self.assertEqual(
                db.query_one("SELECT title FROM notes WHERE id = ?", (sync_id_2,))["title"],
                "Dual",
            )

            # SYNC_PRIMARY reads from sync-core directly
            rollout.set_table_mode("notes", RolloutMode.SYNC_PRIMARY, allow_legacy_fallback=False)
            self.assertEqual(adapter.get_by_legacy_id(1)["title"], "Mismatch")
            self.assertEqual(adapter.get_by_legacy_id(1)["id"], sync_id_1)

            # Emergency rollback reverts to OFF
            rollout.rollback_all()
            self.assertEqual(rollout.get_config("notes").mode, RolloutMode.OFF)
            self.assertEqual(adapter.get_by_legacy_id(1)["title"], "LegacyOnly")


if __name__ == "__main__":
    unittest.main()
