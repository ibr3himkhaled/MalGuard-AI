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
from malguard.ml.ooxml_document_schema import DOCX_SCHEMA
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


def _ooxml_container_vector() -> dict[str, object]:
    """The analyzer's 28-name container dict, metadata labels included."""
    return {
        "analysis_mode": "static_heuristic",
        "ooxml_subtype": "docx",
        "ooxml_family": "word",
        "truncated_reason": None,
        "package_readable": True,
        "has_content_types": True,
    }


def test_ooxml_diagnostics_describe_the_vector_the_model_scored() -> None:
    scored = {name: 0.0 for name in DOCX_SCHEMA.feature_names}

    report = AnalysisExecutor._diagnose(
        _ooxml_container_vector(),
        "ooxml",
        None,
        SimpleNamespace(schema_id=DOCX_SCHEMA.schema_id),
        worker_enrichment={
            "secondary": {"ooxml": {"features": scored, "is_presentationml": False}}
        },
    )

    assert report.contract_id == DOCX_SCHEMA.schema_id
    assert report.missing_required_count == 0
    assert report.unexpected_count == 0
    assert report.type_mismatch_count == 0
    for flag in (
        "missing_required_features",
        "unexpected_feature_names",
        "type_mismatches",
    ):
        assert flag not in report.warnings


def test_ooxml_container_metadata_is_not_judged_as_a_feature_type() -> None:
    report = AnalysisExecutor._diagnose(_ooxml_container_vector(), "ooxml", None, None)

    # Four string/null labels are present; none may be reported as a type
    # mismatch just because the model input is numeric.
    assert report.type_mismatch_count == 0
    assert "type_mismatches" not in report.warnings
