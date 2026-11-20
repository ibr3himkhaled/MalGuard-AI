"""Candidate C2 production feature contract: dotnet_metadata_hybrid_v1.

The 469-feature contract the frozen Candidate C2 artifact was trained and
externally evaluated against: the 373-feature PE contract
(:data:`malguard.ml.pe_schema.PE_SCHEMA`) followed by the 96-feature managed
.NET metadata contract (:mod:`malguard.ml.dotnet_metadata_schema`), in exactly
that vector order.

This module is a *declaration* of the contract the research campaign froze
(experiment ``dotnet_model_improvement_2026-11-14``, candidate C2, hybrid
schema id ``b8183b1021864992``). The name list is assembled from the two
constituent contracts rather than written out by hand, so it cannot drift
from its sources. Nothing here modifies either parent contract.
"""
from __future__ import annotations

from malguard.ml.dotnet_metadata_schema import EXTRACTOR_VERSION as META_EXTRACTOR_VERSION
from malguard.ml.dotnet_metadata_schema import FEATURE_NAMES as META_FEATURE_NAMES
from malguard.ml.dotnet_metadata_schema import N_FEATURES as N_META_FEATURES
from malguard.ml.dotnet_metadata_schema import SCHEMA_NAME as META_SCHEMA_NAME
from malguard.ml.pe_schema import PE_SCHEMA
from malguard.ml.schema import FeatureSchema

SCHEMA_NAME = "dotnet_metadata_hybrid_v1"
SCHEMA_VERSION = "1.0.0"

FEATURE_NAMES: tuple[str, ...] = tuple(PE_SCHEMA.feature_names) + tuple(META_FEATURE_NAMES)

assert len(FEATURE_NAMES) == len(PE_SCHEMA.feature_names) + N_META_FEATURES == 469

HYBRID_SCHEMA_ID = "b8183b1021864992"

DOTNET_HYBRID_SCHEMA = FeatureSchema(
    schema_version=SCHEMA_VERSION,
    label="dotnet_metadata_hybrid_v1",
    feature_names=FEATURE_NAMES,
    required_keys=frozenset(FEATURE_NAMES),
    optional_keys=frozenset(),
    dtype="float64",
    extractor=(
        "malguard.ml.universal_features.extract_raw_features -> "
        "malguard.ml.pe_features.flatten_pe_features (PE block, 373) + "
        "malguard.ml.dotnet_metadata_features.extract_features (metadata block, 96)"
    ),
    extractor_version=f"pe:{PE_SCHEMA.extractor_version}; meta:{META_EXTRACTOR_VERSION}",
    preprocessing=(
        "PE block: raw thrember features flattened into PE contract order, "
        "safe_float coercion to float64; metadata block: dotnet_metadata_v1 "
        "extractor output in contract order (missing vector is all zeros, "
        "documented by the schema module); blocks concatenated PE-first"
    ),
    missing_value_policy=(
        "required keys must be present and numeric or the vector is rejected; "
        "unparseable CLR metadata withholds the metadata block keys so the "
        "schema check refuses the vector (abstention), matching the validated "
        "external-evaluation behaviour where extraction failures are never "
        "scored as benign"
    ),
    compatible_models=("dotnet_candidate",),
)

__all__ = [
    "DOTNET_HYBRID_SCHEMA",
    "FEATURE_NAMES",
    "HYBRID_SCHEMA_ID",
    "META_FEATURE_NAMES",
    "META_SCHEMA_NAME",
    "N_META_FEATURES",
    "SCHEMA_NAME",
    "SCHEMA_VERSION",
]
