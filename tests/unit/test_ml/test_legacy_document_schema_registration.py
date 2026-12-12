"""The 88-feature legacy Word/Excel serving contract must be registered.

The shipped document models consume exactly 88 measurements; the 89-name
training contract adds ``document_type_code`` that inference never supplies.
Before registration ``_schema_for`` could not bind the model to any contract, so
the prediction was stamped with an anonymous ``unregistered`` schema id and
diagnostics described the analyzer's 21-name container dict instead of the
vector the model scored.
"""

from __future__ import annotations

from dataclasses import dataclass

from malguard.execution.executor import AnalysisExecutor
from malguard.ml.document_malware_features import extract_document_malware_features
from malguard.ml.document_malware_schema import (
    DOCUMENT_MALWARE_MEASURED_SCHEMA,
    MEASURED_FEATURE_NAMES,
)
from malguard.ml.engine import _registered_schemas
from tests.conftest import build_legacy_office_cfb_fixture


@dataclass
class _MLResult:
    schema_id: str = DOCUMENT_MALWARE_MEASURED_SCHEMA.schema_id


def test_the_measured_document_contract_is_registered() -> None:
    registered = {schema.schema_id for schema in _registered_schemas()}

    assert len(MEASURED_FEATURE_NAMES) == 88
    assert DOCUMENT_MALWARE_MEASURED_SCHEMA.schema_id in registered


def test_diagnostics_judge_the_scored_document_vector() -> None:
    vector = extract_document_malware_features(build_legacy_office_cfb_fixture("doc"))
    analyzed = {
        "analysis_mode": "static_heuristic",
        "legacy_subtype": "doc",
        "subtype_evidence": "worddocument",
    }

    diagnostics = AnalysisExecutor._diagnose(
        analyzed,
        "legacy_office",
        None,
        _MLResult(),
        worker_enrichment={"secondary": {"legacy_document": vector}},
    )

    assert diagnostics.contract_id == DOCUMENT_MALWARE_MEASURED_SCHEMA.schema_id
    assert diagnostics.observed_count == 88
    assert diagnostics.type_mismatch_count == 0
    assert diagnostics.missing_required_count == 0
    assert diagnostics.unexpected_count == 0
