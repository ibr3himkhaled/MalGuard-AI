from __future__ import annotations

import json
from pathlib import Path

import pytest

from malguard.ml.schema import contract_schema_id
from malguard.ml.universal_features import required_feature_keys
from malguard.ml.universal_schema import (
    FEATURE_NAMES,
    OPTIONAL_KEYS,
    REQUIRED_KEYS,
    SCHEMA_VERSION,
    UNIVERSAL_SCHEMA,
)
from tests.conftest import requires_models  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_models

REPO_ROOT = Path(__file__).resolve().parents[3]
MODEL_DIR = REPO_ROOT / "models"
MODEL_METADATA_FILES = ("xgboost_v1.0.json", "lightgbm_v1.0.json", "random_forest_v1.0.json")


class TestContractMatchesRegisteredModels:
    @pytest.mark.parametrize("metadata_file", MODEL_METADATA_FILES)
    def test_feature_names_match_the_model_exactly_in_order(
        self, metadata_file: str
    ) -> None:
        metadata = json.loads((MODEL_DIR / metadata_file).read_text(encoding="utf-8"))
        assert metadata["feature_names"] == list(FEATURE_NAMES)

    @pytest.mark.parametrize("metadata_file", MODEL_METADATA_FILES)
    def test_every_model_was_trained_against_this_schema_version(
        self, metadata_file: str
    ) -> None:
        metadata = json.loads((MODEL_DIR / metadata_file).read_text(encoding="utf-8"))
        assert metadata["target_analyzer"] == UNIVERSAL_SCHEMA.label
        assert len(metadata["feature_names"]) == len(FEATURE_NAMES)

    def test_registered_models_agree_with_each_other(self) -> None:
        reference = None
        for metadata_file in MODEL_METADATA_FILES:
            metadata = json.loads((MODEL_DIR / metadata_file).read_text(encoding="utf-8"))
            if reference is None:
                reference = metadata["feature_names"]
            assert metadata["feature_names"] == reference


class TestContractShape:
    def test_required_and_optional_partition_the_schema(self) -> None:
        assert REQUIRED_KEYS.isdisjoint(OPTIONAL_KEYS)
        assert REQUIRED_KEYS | OPTIONAL_KEYS == frozenset(FEATURE_NAMES)

    def test_required_keys_are_the_extractor_guarantees(self) -> None:
        assert REQUIRED_KEYS == required_feature_keys()
        assert len(REQUIRED_KEYS) == 55

    def test_optional_keys_are_the_training_zero_fills(self) -> None:
        assert len(OPTIONAL_KEYS) == 176
        assert len(FEATURE_NAMES) == 231

    def test_schema_is_ordered_and_sorted_like_training(self) -> None:
        assert list(FEATURE_NAMES) == sorted(FEATURE_NAMES)


class TestSchemaIdDetectsChange:
    def _kwargs(self, **overrides):
        base = dict(
            schema_version=UNIVERSAL_SCHEMA.schema_version,
            feature_names=UNIVERSAL_SCHEMA.feature_names,
            dtype=UNIVERSAL_SCHEMA.dtype,
            extractor=UNIVERSAL_SCHEMA.extractor,
            extractor_version=UNIVERSAL_SCHEMA.extractor_version,
            missing_value_policy=UNIVERSAL_SCHEMA.missing_value_policy,
            preprocessing=UNIVERSAL_SCHEMA.preprocessing,
        )
        base.update(overrides)
        return base

    def test_contract_fields_are_populated(self) -> None:
        assert UNIVERSAL_SCHEMA.schema_version == SCHEMA_VERSION
        assert UNIVERSAL_SCHEMA.dtype == "float64"
        assert "thrember" in UNIVERSAL_SCHEMA.extractor
        assert "thrember" in UNIVERSAL_SCHEMA.extractor_version
        assert "thrember" in UNIVERSAL_SCHEMA.preprocessing
        assert "0.0" in UNIVERSAL_SCHEMA.missing_value_policy

    def test_baseline_id_is_stable(self) -> None:
        assert contract_schema_id(**self._kwargs()) == UNIVERSAL_SCHEMA.schema_id

    def test_reordering_changes_the_id(self) -> None:
        reordered = tuple(reversed(FEATURE_NAMES))
        assert contract_schema_id(**self._kwargs(feature_names=reordered)) != (
            UNIVERSAL_SCHEMA.schema_id
        )

    def test_swatch_of_swapped_names_changes_the_id(self) -> None:
        swapped = list(FEATURE_NAMES)
        swapped[0], swapped[1] = swapped[1], swapped[0]
        assert contract_schema_id(**self._kwargs(feature_names=swapped)) != (
            UNIVERSAL_SCHEMA.schema_id
        )

    def test_renaming_changes_the_id(self) -> None:
        renamed = list(FEATURE_NAMES)
        renamed[0] = renamed[0] + "_renamed"
        assert contract_schema_id(**self._kwargs(feature_names=renamed)) != (
            UNIVERSAL_SCHEMA.schema_id
        )

    @pytest.mark.parametrize(
        "field",
        [
            "schema_version",
            "dtype",
            "extractor",
            "extractor_version",
            "missing_value_policy",
            "preprocessing",
        ],
    )
    def test_every_contract_field_is_part_of_the_id(self, field: str) -> None:
        overrides = {field: "something-else"}
        assert contract_schema_id(**self._kwargs(**overrides)) != UNIVERSAL_SCHEMA.schema_id

    def test_describes_requires_exact_order(self) -> None:
        assert UNIVERSAL_SCHEMA.describes(list(FEATURE_NAMES))
        assert not UNIVERSAL_SCHEMA.describes(list(reversed(FEATURE_NAMES)))
        assert not UNIVERSAL_SCHEMA.describes(list(FEATURE_NAMES)[:-1])


class TestSchemaRecordsTheContract:
    def test_names_id_stays_order_insensitive_for_stored_records(self) -> None:
        """Milestone M2 records used an order-insensitive id; keep it available."""
        from malguard.ml.schema import feature_schema_id

        assert UNIVERSAL_SCHEMA.names_id == feature_schema_id(list(FEATURE_NAMES))

    def test_compatible_models_are_declared(self) -> None:
        assert "xgboost:1.0" in UNIVERSAL_SCHEMA.compatible_models
        assert "lightgbm:1.0" in UNIVERSAL_SCHEMA.compatible_models
        assert "random_forest:1.0" in UNIVERSAL_SCHEMA.compatible_models
