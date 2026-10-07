"""Machine-readable feature-schema contract for the ELF candidate (v0.1.0).

Contract form of the dedicated ELF feature schema used by the first
``elf_malware_candidate v0.1.0`` (experimental, inactive). It is **not** the
universal 231-feature schema and shares no column list with ``pe_schema``,
``document_malware_schema`` or ``script_schema``.

Versioning rules (mirroring ``pe_schema``):
* ``schema_version`` bumps when the meaning of any column changes.
* ``schema_id`` is the order-sensitive digest of the whole contract: reordering,
  renaming, dtype/extractor/preprocessing or missing-value changes all produce a
  different id.
* The name list is a constant vocabulary; nothing here is derived from training
  data.
"""

from __future__ import annotations

from malguard.ml.elf_features import (
    ELF_FEATURE_NAMES,
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
)
from malguard.ml.schema import FeatureSchema

#: Version of the ELF feature contract, not of the model.
ELF_SCHEMA_VERSION = "0.1.0"

#: The strict contract: every column is required, none are zero-filled optional
#: keys. The extractor always emits every name, so an incomplete vector is a
#: mismatch rather than a silently-padded prediction.
ELF_SCHEMA: FeatureSchema = FeatureSchema(
    schema_version=ELF_SCHEMA_VERSION,
    label="ELF/Linux static binary features (elf_malware_candidate v0.1.0)",
    feature_names=ELF_FEATURE_NAMES,
    required_keys=frozenset(ELF_FEATURE_NAMES),
    optional_keys=frozenset(),
    dtype="float64",
    extractor=EXTRACTOR_NAME,
    extractor_version=EXTRACTOR_VERSION,
    preprocessing="no-imputation",
    missing_value_policy="must-predict",
    compatible_models=("xgboost", "lightgbm", "random_forest"),
)

#: The order-sensitive contract digest. Callers should record this on artifacts
#: so a feature vector is provably the one the model was trained on.
ELF_SCHEMA_ID: str = ELF_SCHEMA.schema_id


def elf_feature_order() -> tuple[str, ...]:
    """Ordered feature names for this contract (same object as the contract)."""
    return ELF_SCHEMA.feature_names


__all__ = [
    "ELF_SCHEMA",
    "ELF_SCHEMA_ID",
    "ELF_SCHEMA_VERSION",
    "elf_feature_order",
]
