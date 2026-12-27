"""LegacyRepositoryAdapter: non-destructive DAO wrapper for staged migration."""

from __future__ import annotations

from typing import Any, Protocol

from sync_core import OutboxManager, validate_identifier

from .id_map import LegacyIdMap
from .rollout import RolloutMode, StagedRolloutController


class LegacyDAO(Protocol):
    """Minimal contract expected from a legacy repository/DAO."""

    def get_by_id(self, legacy_id: str | int) -> dict[str, Any] | None: ...
    def upsert(self, legacy_id: str | int, payload: dict[str, Any]) -> None: ...
    def delete(self, legacy_id: str | int) -> None: ...


class LegacyRepositoryAdapter:
    """Wraps a legacy DAO to perform staged SHADOW / DUAL_WRITE / SYNC_PRIMARY migration."""

    def __init__(
        self,
        *,
        table_name: str,
        legacy_dao: LegacyDAO,
        outbox: OutboxManager,
        id_map: LegacyIdMap,
        rollout: StagedRolloutController,
    ) -> None:
        self.table_name = validate_identifier(table_name, "table_name")
        self.legacy_dao = legacy_dao
        self.outbox = outbox
        self.id_map = id_map
        self.rollout = rollout

    def _read_sync_row(self, sync_id: str) -> dict[str, Any] | None:
        row = self.outbox.db.query_one(
            f"SELECT * FROM {self.table_name} WHERE id = ? AND tenant_id = ? AND is_deleted = 0",
            (sync_id, self.outbox.scope.tenant_id),
        )
        return dict(row) if row is not None else None

    def get_by_legacy_id(self, legacy_id: str | int) -> dict[str, Any] | None:
        cfg = self.rollout.get_config(self.table_name)
        if cfg.mode == RolloutMode.OFF:
            return self.legacy_dao.get_by_id(legacy_id)

        sync_id = self.id_map.resolve_sync_id(self.table_name, legacy_id)
        if cfg.mode == RolloutMode.SYNC_PRIMARY:
            if sync_id is not None:
                sync_row = self._read_sync_row(sync_id)
                if sync_row is not None:
                    return sync_row
            if cfg.allow_legacy_fallback:
                return self.legacy_dao.get_by_id(legacy_id)
            return None

        # SHADOW or DUAL_WRITE: legacy stays authoritative; compare against sync table.
        legacy_row = self.legacy_dao.get_by_id(legacy_id)
        if cfg.on_drift is not None and sync_id is not None:
            sync_row = self._read_sync_row(sync_id)
            if legacy_row is not None or sync_row is not None:
                # Compare non-metadata business fields only
                if legacy_row is None or sync_row is None or any(
                    sync_row.get(k) != v for k, v in legacy_row.items() if k in sync_row
                ):
                    cfg.on_drift(self.table_name, str(legacy_id), legacy_row, sync_row)
        return legacy_row

    def upsert(self, legacy_id: str | int, payload: dict[str, Any], *, is_new: bool = False) -> str | None:
        cfg = self.rollout.get_config(self.table_name)
        if cfg.mode == RolloutMode.OFF:
            self.legacy_dao.upsert(legacy_id, payload)
            return None

        if cfg.mode == RolloutMode.SHADOW:
            self.legacy_dao.upsert(legacy_id, payload)
            return self.id_map.resolve_sync_id(self.table_name, legacy_id)

        sync_id = self.id_map.get_or_create_sync_id(self.table_name, legacy_id)
        op = "INSERT" if is_new else "UPDATE"

        if cfg.mode == RolloutMode.DUAL_WRITE:
            self.legacy_dao.upsert(legacy_id, payload)
            self.outbox.write_and_enqueue(
                table_name=self.table_name,
                row_id=sync_id,
                operation=op,
                payload=payload,
            )
            return sync_id

        # SYNC_PRIMARY: sync-core is authoritative; mirror to legacy only if fallback enabled.
        self.outbox.write_and_enqueue(
            table_name=self.table_name,
            row_id=sync_id,
            operation=op,
            payload=payload,
        )
        if cfg.allow_legacy_fallback:
            self.legacy_dao.upsert(legacy_id, payload)
        return sync_id

    def delete(self, legacy_id: str | int) -> str | None:
        cfg = self.rollout.get_config(self.table_name)
        if cfg.mode == RolloutMode.OFF:
            self.legacy_dao.delete(legacy_id)
            return None

        if cfg.mode == RolloutMode.SHADOW:
            self.legacy_dao.delete(legacy_id)
            return self.id_map.resolve_sync_id(self.table_name, legacy_id)

        sync_id = self.id_map.get_or_create_sync_id(self.table_name, legacy_id)
        if cfg.mode == RolloutMode.DUAL_WRITE:
            self.legacy_dao.delete(legacy_id)
            self.outbox.write_and_enqueue(
                table_name=self.table_name,
                row_id=sync_id,
                operation="DELETE",
                payload=None,
            )
            return sync_id

        self.outbox.write_and_enqueue(
            table_name=self.table_name,
            row_id=sync_id,
            operation="DELETE",
            payload=None,
        )
        if cfg.allow_legacy_fallback:
            self.legacy_dao.delete(legacy_id)
        return sync_id

    def backfill_record(self, legacy_id: str | int, payload: dict[str, Any]) -> str:
        """One-shot idempotent backfill from legacy storage into sync-core + outbox."""
        sync_id = self.id_map.get_or_create_sync_id(self.table_name, legacy_id)
        self.outbox.write_and_enqueue(
            table_name=self.table_name,
            row_id=sync_id,
            operation="INSERT",
            payload=payload,
        )
        return sync_id
