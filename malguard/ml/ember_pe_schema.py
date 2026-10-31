"""Machine-readable feature-schema contract for the EMBER2024 Win64 candidate.

The contract is the ordered 2,568-column EMBER2024 PE Feature Version 3
vector.  It is intentionally distinct from the Win32 (373-column) and ELF
(619-column) contracts: a Win64 model may only be handed a Win64 vector.
"""

from __future__ import annotations

from malguard.ml.ember_pe_features import (
    EMBER_PE_FEATURE_NAMES,
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
)
from malguard.ml.schema import FeatureSchema

#: EMBER2024 PE Feature Version 3.
EMBER_PE_SCHEMA_VERSION = "3.0.0"

#: Strict contract: every column must be present, none are zero-filled.
EMBER_PE_SCHEMA: FeatureSchema = FeatureSchema(
    schema_version=EMBER_PE_SCHEMA_VERSION,
    label="Win64/PE EMBER2024 PE Feature Version 3 (win64_candidate v0.3.0)",
    feature_names=EMBER_PE_FEATURE_NAMES,
    required_keys=frozenset(EMBER_PE_FEATURE_NAMES),
    optional_keys=frozenset(),
    dtype="float32",
    extractor=EXTRACTOR_NAME,
    extractor_version=EXTRACTOR_VERSION,
    preprocessing="no-imputation",
    missing_value_policy="must-predict",
    compatible_models=("xgboost",),
)

#: The order-sensitive contract digest.
EMBER_PE_SCHEMA_ID: str = EMBER_PE_SCHEMA.schema_id


def ember_pe_feature_order() -> tuple[str, ...]:
    """Ordered feature names for this contract."""
    return EMBER_PE_SCHEMA.feature_names


__all__ = [
    "EMBER_PE_SCHEMA",
    "EMBER_PE_SCHEMA_ID",
    "EMBER_PE_SCHEMA_VERSION",
    "ember_pe_feature_order",
]
