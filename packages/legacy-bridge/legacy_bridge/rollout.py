"""Staged rollout controller for safe, reversible migration of legacy repositories."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable


class RolloutMode(str, Enum):
    """Progressive migration stages."""

    OFF = "OFF"  # Legacy only; zero sync-core writes.
    SHADOW = "SHADOW"  # Legacy is authoritative; mirror reads to compare drift.
    DUAL_WRITE = "DUAL_WRITE"  # Legacy authoritative; writes also mirrored to sync-core outbox.
    SYNC_PRIMARY = "SYNC_PRIMARY"  # sync-core authoritative; optional fallback to legacy.


@dataclass(frozen=True)
class RolloutConfig:
    mode: RolloutMode = RolloutMode.OFF
    allow_legacy_fallback: bool = True
    on_drift: Callable[[str, str, dict[str, object] | None, dict[str, object] | None], None] | None = None


class StagedRolloutController:
    """Evaluates rollout mode for a given table or tenant with instant rollback."""

    def __init__(self, default_config: RolloutConfig | None = None) -> None:
        self._default = default_config or RolloutConfig()
        self._table_overrides: dict[str, RolloutConfig] = {}

    def set_table_mode(self, table_name: str, mode: RolloutMode, *, allow_legacy_fallback: bool = True) -> None:
        self._table_overrides[table_name] = RolloutConfig(
            mode=mode,
            allow_legacy_fallback=allow_legacy_fallback,
            on_drift=self._default.on_drift,
        )

    def get_config(self, table_name: str) -> RolloutConfig:
        return self._table_overrides.get(table_name, self._default)

    def rollback_all(self) -> None:
        """Emergency kill-switch: revert default and all overrides to OFF."""
        self._default = RolloutConfig(mode=RolloutMode.OFF, allow_legacy_fallback=True, on_drift=self._default.on_drift)
        self._table_overrides.clear()
