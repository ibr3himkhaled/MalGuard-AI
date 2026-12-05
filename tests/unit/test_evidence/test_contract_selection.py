"""Diagnostics and extraction provenance must use the real feature contract.

The reference analysis was a PE file whose model scored the 373-name PE
contract, while diagnostics measured it against the 231-name universal subset:
165 names were reported "unexpected". The vector the model received was
actually built from the PE contract, so the report was describing the wrong
contract.
"""

from __future__ import annotations

from types import SimpleNamespace

from malguard.execution.executor import AnalysisExecutor
from malguard.execution.worker import _extraction_provenance
from malguard.ml.pe_schema import PE_SCHEMA
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA


def _pe_vector() -> dict[str, float]:
    vector = {name: 0.0 for name in PE_SCHEMA.feature_names}
    vector["suspicious_api_count"] = 3.0  # static indicator, not a model input
    return vector


def test_pe_diagnostics_use_the_model_contract() -> None:
    report = AnalysisExecutor._diagnose(
        _pe_vector(),
        "pe",
        None,
        SimpleNamespace(schema_id=PE_SCHEMA.schema_id),
    )

    assert report.contract_id == PE_SCHEMA.schema_id
    assert report.missing_required_count == 0
    assert report.unexpected_names == ("suspicious_api_count",)


def test_pe_diagnostics_fall_back_to_pe_contract_without_a_model() -> None:
    report = AnalysisExecutor._diagnose(_pe_vector(), "pe", None, None)

    assert report.contract_id == PE_SCHEMA.schema_id
    assert report.unexpected_names == ("suspicious_api_count",)


def test_pdf_diagnostics_stay_on_the_universal_contract() -> None:
    vector = {name: 0.0 for name in UNIVERSAL_SCHEMA.feature_names}
    report = AnalysisExecutor._diagnose(vector, "pdf", None, None)

    assert report.contract_id == UNIVERSAL_SCHEMA.schema_id
    assert report.unexpected_names == ()


def test_pe_extraction_provenance_uses_the_pe_contract() -> None:
    record = _extraction_provenance("pe", "pe", _pe_vector(), None)

    assert record["contract_id"] == PE_SCHEMA.schema_id
    assert record["extra_names"] == ["suspicious_api_count"]
