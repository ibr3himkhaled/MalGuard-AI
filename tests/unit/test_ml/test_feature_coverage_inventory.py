"""The feature-coverage matrix must not drift from the contracts it documents.

``docs/ml/FEATURE_COVERAGE_MATRIX.md`` states a version, feature count,
required/optional split and missing-value policy for every shipped feature
contract. Those numbers were read from the live contract objects, and a test
is what keeps them true if the contracts move again: bumping a schema without
updating the matrix (or vice versa) fails here instead of quietly contradicting
the documentation.
"""

from __future__ import annotations

import pytest

from malguard.ml.document_malware_schema import DOCUMENT_MALWARE_SCHEMA
from malguard.ml.elf_schema import ELF_SCHEMA
from malguard.ml.pdf_malware_schema import PDF_MALWARE_SCHEMA
from malguard.ml.pe_schema import PE_SCHEMA
from malguard.ml.schema import FeatureSchema
from malguard.ml.script_schema import SCRIPT_SCHEMA
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

#: Exactly the table in ``docs/ml/FEATURE_COVERAGE_MATRIX.md`` §1. The policy
#: class keywords are the contract's own missing-value policy wording.
CONTRACT_TABLE = [
    pytest.param(
        UNIVERSAL_SCHEMA,
        "1.0.0",
        231,
        55,
        176,
        "required keys must be present",
        id="universal",
    ),
    pytest.param(PE_SCHEMA, "1.2.0", 373, 158, 215, "required keys must be present", id="pe"),
    pytest.param(
        PDF_MALWARE_SCHEMA,
        "0.1.0",
        51,
        50,
        1,
        "every key in FEATURE_NAMES is always present",
        id="pdf_malware",
    ),
    pytest.param(
        DOCUMENT_MALWARE_SCHEMA,
        "0.1.0",
        89,
        88,
        1,
        "every key in FEATURE_NAMES is always present",
        id="document_malware",
    ),
    pytest.param(ELF_SCHEMA, "0.1.0", 93, 93, 0, "must-predict", id="elf"),
    pytest.param(
        SCRIPT_SCHEMA,
        "0.1.0",
        55,
        55,
        0,
        "every key in FEATURE_NAMES is always present",
        id="script",
    ),
]


@pytest.mark.parametrize("schema,version,feats,required,optional,policy", CONTRACT_TABLE)
def test_contract_inventory_matches_the_documented_matrix(
    schema: FeatureSchema,
    version: str,
    feats: int,
    required: int,
    optional: int,
    policy: str,
) -> None:
    assert schema.schema_version == version
    assert len(schema.feature_names) == feats
    assert len(schema.required_keys) == required
    assert len(schema.optional_keys) == optional
    assert optional == feats - required, "optional keys must partition the contract"
    assert policy in schema.missing_value_policy


def test_vectorize_ignores_unexpected_and_never_fills_required() -> None:
    """Only contract names reach the estimator; only optionals may be filled."""
    from malguard.ml.engine import MLEngine
    from malguard.ml.schema import FeatureSchemaMismatch

    seen = MLEngine._vectorize(
        None, {"a": 1.0, "b": 2.0, "unexpected": 99.0}, ["a", "b"], None
    )
    assert seen.tolist() == [[1.0, 2.0]]

    filled = MLEngine._vectorize(None, {"a": 1.0}, ["a", "b"], frozenset({"b"}))
    assert filled.tolist() == [[1.0, 0.0]]

    # A missing required key is an error, not a silent zero dressed as a
    # measurement.
    with pytest.raises(FeatureSchemaMismatch):
        MLEngine._vectorize(None, {"a": 1.0}, ["a", "b"], frozenset())


def test_no_optional_key_is_also_required() -> None:
    """The split is a partition, not a filter -- partitioning is what lets
    ``_vectorize`` zero-fill optionals only."""
    for param in CONTRACT_TABLE:
        schema = param.values[0]
        assert not schema.required_keys & schema.optional_keys
