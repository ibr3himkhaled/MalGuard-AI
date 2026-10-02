from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd

from config.settings import settings
from malguard.common.types import DatasetHealthReport, DatasetMetadata
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.core.exceptions import DatasetNotFound
from malguard.datasets.base import BaseDatasetAdapter
from malguard.datasets.validation import ValidationState, ValidationTier


class DatasetManager:
    """Registry of dataset adapters plus state-aware accessors.

    M8 changes:

    * no import-time module singleton — the previous ``dataset_manager`` was
      never imported anywhere, and constructing it at import time created
      directories as a side effect of merely importing the module.
    * :meth:`probe` / :meth:`validate` expose honest per-dataset state instead of
      forcing callers to call ``adapter.validate()`` and trust a roll-up.
    * :meth:`prepare_for_training` refuses to run on a dataset that has not been
      validated against a declared contract.
    """

    def __init__(self, dataset_dir: Path | None = None) -> None:
        self.dataset_dir = dataset_dir or settings.dataset_path
        self._adapters: dict[str, BaseDatasetAdapter] = {}

    def register(self, adapter: BaseDatasetAdapter) -> None:
        if not adapter.name:
            raise ValueError("adapter must have a non-empty name")
        if adapter.name in self._adapters:
            raise ValueError(f"dataset already registered: {adapter.name!r}")
        self._adapters[adapter.name] = adapter

    def get(self, name: str) -> BaseDatasetAdapter:
        adapter = self._adapters.get(name)
        if adapter is None:
            raise DatasetNotFound(name)
        return adapter

    def list_adapters(self) -> list[BaseDatasetAdapter]:
        return list(self._adapters.values())

    def list_names(self) -> list[str]:
        return list(self._adapters)

    def __contains__(self, name: object) -> bool:
        return name in self._adapters

    def __len__(self) -> int:
        return len(self._adapters)

    # -- metadata / health ------------------------------------------------
    def list_datasets(self, *, include_counts: bool = False) -> list[DatasetMetadata]:
        return [
            a.metadata(include_counts=include_counts) for a in self._adapters.values()
        ]

    def get_metadata(self, name: str, *, include_counts: bool = False) -> DatasetMetadata:
        return self.get(name).metadata(include_counts=include_counts)

    def get_health(self, name: str, *, max_rows: int = 200_000) -> DatasetHealthReport:
        return self.get(name).validate(max_rows=max_rows)

    # -- M8 state-aware surface -------------------------------------------
    def probe(self, name: str, *, max_files: int = 5_000):
        """Stat-only presence check. Cheap enough for a request handler."""
        return self.get(name).probe(max_files=max_files)

    def validate(self, name: str, tier: ValidationTier = ValidationTier.STRUCTURE, **kw: Any):
        """Run a specific tier. Deeper tiers are expensive; do not call in a handler."""
        return self.get(name).validate_tier(tier, **kw)

    def inventory(self, *, max_files: int = 5_000) -> list[dict[str, Any]]:
        """Path-free inventory of every registered dataset."""
        return [a.inventory_entry(max_files=max_files) for a in self._adapters.values()]

    def states(self, *, max_files: int = 5_000) -> dict[str, str]:
        return {
            a.name: a.probe(max_files=max_files).state.value
            for a in self._adapters.values()
        }

    def ensure_dir(self) -> Path:
        safe_ensure_dir(self.dataset_dir)
        return self.dataset_dir

    # -- training ---------------------------------------------------------
    def prepare_for_training(
        self,
        name: str,
        test_size: float = 0.15,
        val_size: float = 0.15,
        random_state: int = 42,
    ) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, pd.Series]:
        """Split a dataset into train/val/test with correct proportions.

        M8 fixes: the old implementation computed ``val_ratio`` and then ignored
        it, hard-coding ``test_size=0.5`` for the second split. That made
        ``val_size`` silently inert — ask for ``val_size=0.30`` and you still got
        50/50.

        It also refuses to run on an unvalidated dataset. M8's rule is that
        training compatibility is never inferred from feature dimensionality
        alone: a dataset must validate against a declared contract first.
        """
        if not 0 < test_size < 1:
            raise ValueError(f"test_size must be in (0, 1), got {test_size}")
        if not 0 < val_size < 1:
            raise ValueError(f"val_size must be in (0, 1), got {val_size}")
        if test_size + val_size >= 1:
            raise ValueError(
                f"test_size + val_size must be < 1, got {test_size + val_size}"
            )

        from sklearn.model_selection import train_test_split

        adapter = self.get(name)

        contract = adapter.contract
        if not contract.expected_features:
            raise DatasetNotReady(
                f"{name!r} has no declared feature contract, so training "
                "compatibility cannot be established; refusing to split"
            )
        # Compatibility requires *positive* evidence, not merely the absence of a
        # failure. A schema check that is still pending (bounded, truncated, or
        # never run) proves nothing, and letting it through is how a dataset
        # that was never validated ends up training a model.
        lab = adapter.validate_tier(ValidationTier.SCHEMA)
        if lab.state is not ValidationState.VALIDATED:
            schema_check = lab.check("schema_contract")
            detail = schema_check.detail if schema_check else "no schema_contract check recorded"
            raise DatasetNotReady(
                f"{name!r} is not schema-validated against its declared contract "
                f"(state={lab.state.value}, tier={lab.tier_reached.value}, {detail}); "
                "refusing to split"
            )

        X, y = adapter.load()
        if len(X) == 0:
            raise DatasetNotReady(f"{name!r} loaded 0 rows; refusing to split")

        X_train, X_temp, y_train, y_temp = train_test_split(
            X, y, test_size=test_size + val_size, random_state=random_state, stratify=y
        )
        # Relative to X_temp, the test share is test_size / (test_size + val_size).
        test_ratio = test_size / (test_size + val_size)
        X_val, X_test, y_val, y_test = train_test_split(
            X_temp, y_temp, test_size=test_ratio, random_state=random_state, stratify=y_temp
        )
        return X_train, X_val, X_test, y_train, y_val, y_test


class DatasetNotReady(RuntimeError):
    """Raised when a dataset is not in a state that permits the requested work.

    Distinct from :class:`DatasetNotFound`: the dataset is registered and may
    even be present on disk, but it is not ready — for example it has no declared
    contract, or it failed schema validation.
    """
