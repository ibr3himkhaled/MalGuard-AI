"""Machine-readable feature-schema contract for the EMBER2024 ELF candidate.

Contract form of the dedicated ELF feature schema using EMBER2024 features.
"""

from __future__ import annotations

from malguard.ml.ember_elf_features import (
    EMBER_ELF_FEATURE_NAMES,
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
)
from malguard.ml.schema import FeatureSchema

#: Version of the EMBER ELF feature contract
EMBER_ELF_SCHEMA_VERSION = "0.2.0"

#: The strict contract: every column is required, none are zero-filled optional keys
EMBER_ELF_SCHEMA: FeatureSchema = FeatureSchema(
    schema_version=EMBER_ELF_SCHEMA_VERSION,
    label="ELF/Linux EMBER2024 features (ember_elf_candidate v0.2.0)",
    feature_names=EMBER_ELF_FEATURE_NAMES,
    required_keys=frozenset(EMBER_ELF_FEATURE_NAMES),
    optional_keys=frozenset(),
    dtype="float64",
    extractor=EXTRACTOR_NAME,
    extractor_version=EXTRACTOR_VERSION,
    preprocessing="no-imputation",
    missing_value_policy="must-predict",
    compatible_models=("xgboost", "lightgbm", "random_forest"),
)

#: The order-sensitive contract digest
EMBER_ELF_SCHEMA_ID: str = EMBER_ELF_SCHEMA.schema_id


def ember_elf_feature_order() -> tuple[str, ...]:
    """Ordered feature names for this contract."""
    return EMBER_ELF_SCHEMA.feature_names


__all__ = [
    "EMBER_ELF_SCHEMA",
    "EMBER_ELF_SCHEMA_ID",
    "EMBER_ELF_SCHEMA_VERSION",
    "ember_elf_feature_order",
]
