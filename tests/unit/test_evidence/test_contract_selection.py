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
    # ``suspicious_api_count`` is a declared PE analyzer extension, not a
    # model input, so it is not a schema violation.
    assert report.unexpected_count == 0
    assert "suspicious_api_count" not in report.unexpected_names


def test_pe_diagnostics_fall_back_to_pe_contract_without_a_model() -> None:
    report = AnalysisExecutor._diagnose(_pe_vector(), "pe", None, None)

    assert report.contract_id == PE_SCHEMA.schema_id
    assert report.unexpected_count == 0
    assert "suspicious_api_count" not in report.unexpected_names


def test_win64_diagnostics_use_the_ember_contract_and_declare_other_layers() -> None:
    from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA
    from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES

    # The WIN64 vector the model scores, plus the PE contract layer the
    # analyzer also measures for subtype detection and the static indicators.
    vector = {name: 0.0 for name in EMBER_PE_SCHEMA.feature_names}
    vector.update({name: 0.0 for name in PE_FEATURE_NAMES})
    vector["suspicious_api_count"] = 1.0
    report = AnalysisExecutor._diagnose(
        vector,
        "pe",
        None,
        SimpleNamespace(schema_id=EMBER_PE_SCHEMA.schema_id),
    )

    assert report.contract_id == EMBER_PE_SCHEMA.schema_id
    assert report.missing_required_count == 0
    assert report.measured_count == len(EMBER_PE_SCHEMA.feature_names)
    assert report.unexpected_count == 0
    assert "unexpected_feature_names" not in report.warnings
    assert report.extended_count >= len(PE_FEATURE_NAMES)


def test_pdf_diagnostics_stay_on_the_universal_contract() -> None:
    vector = {name: 0.0 for name in UNIVERSAL_SCHEMA.feature_names}
    report = AnalysisExecutor._diagnose(vector, "pdf", None, None)

    assert report.contract_id == UNIVERSAL_SCHEMA.schema_id
    assert report.unexpected_names == ()


def test_pe_extraction_provenance_uses_the_pe_contract() -> None:
    record = _extraction_provenance("pe", "pe", _pe_vector(), None)

    assert record["contract_id"] == PE_SCHEMA.schema_id
    assert record["extra_names"] == ["suspicious_api_count"]


def test_win64_extraction_provenance_uses_the_ember_contract() -> None:
    # A native Win64 image is scored by a model reading the 2,568-column
    # EMBER contract. Completeness must describe that vector, not the
    # 373-column Win32 layer the analyzer also measures for subtype detection.
    from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA

    vector = {name: 0.0 for name in EMBER_PE_SCHEMA.feature_names}
    vector["machine"] = 34404.0  # AMD64
    vector["dd_15_size"] = 0.0  # no CLR header -> win64, not dotnet
    record = _extraction_provenance("pe", "pe", vector, None)

    assert record["contract_id"] == EMBER_PE_SCHEMA.schema_id
    assert record["status"] == "complete"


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


def _archive_container_vector() -> dict[str, object]:
    """The analyzer's 17-name archive vector, metadata label included."""
    return {
        "file_size": 99_811_213,
        "num_files": 448,
        "num_dirs": 44,
        "suspicious_file_count": 1,
        "has_executable": True,
        "has_script": False,
        "nested_archive_depth": 0,
        "max_nested_depth": 0,
        "compression_ratio": 0.9,
        "has_suspicious_filename": False,
        "suspicious_filename_score": 0,
        "num_extensions_unique": 12,
        "largest_file_size": 1_000,
        "total_uncompressed_size": 500_000,
        "limits_truncated": False,
        "truncated_reason": None,
        "unsafe_path_count": 0,
    }


def test_archive_diagnostics_describe_the_vector_the_model_scored() -> None:
    from malguard.ml.archive_schemas import RAR_SCHEMA

    scored = {name: 0.0 for name in RAR_SCHEMA.feature_names}
    scored["rar_entry_count"] = 492.0
    scored["rar_archive_readable"] = 1.0

    report = AnalysisExecutor._diagnose(
        _archive_container_vector(),
        "archive",
        None,
        SimpleNamespace(schema_id=RAR_SCHEMA.schema_id),
        worker_enrichment={
            "secondary": {
                "archive": {
                    "format": "rar",
                    "features": scored,
                    "extraction": {"readable": True, "truncated": False},
                }
            }
        },
    )

    assert report.contract_id == RAR_SCHEMA.schema_id
    assert report.observed_count == len(RAR_SCHEMA.feature_names)
    assert report.measured_count == len(RAR_SCHEMA.feature_names)
    assert report.missing_required_count == 0
    assert report.unexpected_count == 0
    assert report.type_mismatch_count == 0
    assert report.warnings == ()


def test_archive_container_metadata_is_not_judged_as_a_feature_type() -> None:
    report = AnalysisExecutor._diagnose(
        _archive_container_vector(), "archive", None, None
    )

    # ``truncated_reason`` is a label, not a model input.
    assert report.type_mismatch_count == 0
    assert "type_mismatches" not in report.warnings


def test_pe_analyzer_extensions_are_not_reported_as_unexpected() -> None:
    from malguard.analyzers.pe.features import PE_ANALYZER_EXTENSION_NAMES

    vector = {name: 0.0 for name in PE_SCHEMA.feature_names}
    vector.update({name: 0.0 for name in PE_ANALYZER_EXTENSION_NAMES})

    report = AnalysisExecutor._diagnose(
        vector,
        "pe",
        None,
        SimpleNamespace(schema_id=PE_SCHEMA.schema_id),
    )

    assert report.contract_id == PE_SCHEMA.schema_id
    assert report.missing_required_count == 0
    assert report.unexpected_count == 0
    assert "unexpected_feature_names" not in report.warnings


def test_pdf_static_extensions_are_not_reported_as_unexpected() -> None:
    from malguard.analyzers.pdf.features import PDF_ANALYZER_EXTENSION_NAMES

    vector = {name: 0.0 for name in UNIVERSAL_SCHEMA.feature_names}
    vector.update({name: 0 for name in PDF_ANALYZER_EXTENSION_NAMES})

    report = AnalysisExecutor._diagnose(
        vector,
        "pdf",
        None,
        SimpleNamespace(schema_id=UNIVERSAL_SCHEMA.schema_id),
    )

    assert report.contract_id == UNIVERSAL_SCHEMA.schema_id
    assert report.missing_required_count == 0
    assert report.unexpected_count == 0
    assert "unexpected_feature_names" not in report.warnings
