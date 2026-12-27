"""legacy-bridge: non-destructive DAO adapters and legacy_id_map helpers."""

from .adapter import LegacyDAO, LegacyRepositoryAdapter
from .id_map import LEGACY_ID_MAP_DDL, LegacyIdMap
from .rollout import RolloutConfig, RolloutMode, StagedRolloutController

__all__ = [
    "LEGACY_ID_MAP_DDL",
    "LegacyDAO",
    "LegacyIdMap",
    "LegacyRepositoryAdapter",
    "RolloutConfig",
    "RolloutMode",
    "StagedRolloutController",
]
