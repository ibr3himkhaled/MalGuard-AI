"""A worker bundle is authoritative: no API re-parse after an explicit result.

Once the worker returned a secondary-feature section, a missing or failed
section is reported as unavailable. The API process never reads the untrusted
upload again. An OOXML walk that stopped at a metadata/entry budget is
incomplete, so its model is withheld for both Word/Excel and PowerPoint.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from malguard.execution.executor import AnalysisExecutor, _WorkerRejection
from malguard.execution.secondary_features import precomputed_section


def _executor() -> AnalysisExecutor:
    return object.__new__(AnalysisExecutor)


def test_no_worker_bundle_keeps_the_legacy_parse_path() -> None:
    assert precomputed_section(None, "ooxml", "OOXML") == (None, None)


def test_missing_worker_section_is_unavailable_not_reparsed() -> None:
    value, problem = precomputed_section({"archive": {}}, "ooxml", "OOXML")

    assert value is None
    assert problem == "worker did not provide OOXML features"


def test_failed_worker_section_is_unavailable_not_reparsed() -> None:
    value, problem = precomputed_section(
        {"ooxml": {"_error": "RuntimeError: parser crashed"}}, "ooxml", "OOXML"
    )

    assert value is None
    assert "OOXML feature extraction failed" in problem
    assert "parser crashed" in problem


def test_failed_worker_bundle_is_unavailable_for_every_section() -> None:
    value, problem = precomputed_section(
        {"_error": "RuntimeError: worker enrichment crashed"}, "msi", "MSI"
    )

    assert value is None
    assert "MSI features unavailable" in problem


def test_truncated_ooxml_bundle_withholds_word_excel_ml_without_reparse(
    monkeypatch,
) -> None:
    import malguard.analyzers.ooxml.package as package

    def explode(*args, **kwargs):
        raise AssertionError("the API must not re-open the OOXML package")

    monkeypatch.setattr(package, "inspect_package", explode)

    result, error, outcome = _executor()._predict_ooxml_document(
        "C:/unused.docx",
        "sample.docx",
        {
            "ooxml": {
                "package_readable": True,
                "subtype": "docx",
                "has_content_types": True,
                "content_types_readable": True,
                "root_part_present": True,
                "is_presentationml": False,
                "limits_truncated": True,
                "truncated_reason": "max_archive_entries",
                "features": {"word_part_count": 1.0},
            }
        },
    )

    assert result is None
    assert outcome == "withheld"
    assert "truncated" in error
    assert "max_archive_entries" in error


def test_truncated_ooxml_bundle_withholds_powerpoint_ml_without_reparse(
    monkeypatch,
) -> None:
    import malguard.analyzers.ooxml.package as package

    def explode(*args, **kwargs):
        raise AssertionError("the API must not re-open the OOXML package")

    monkeypatch.setattr(package, "inspect_package", explode)

    result, error, outcome = _executor()._predict_pptx_ooxml(
        "C:/unused.pptx",
        "sample.pptx",
        {
            "ooxml": {
                "is_presentationml": True,
                "limits_truncated": True,
                "truncated_reason": "max_zip_central_directory_bytes",
                "pptx_features": {"slide_count": 1.0},
            }
        },
    )

    assert result is None
    assert outcome == "withheld"
    assert "truncated" in error


def test_incomplete_ooxml_bundle_withholds_instead_of_reparsing(monkeypatch) -> None:
    import malguard.analyzers.ooxml.package as package

    def explode(*args, **kwargs):
        raise AssertionError("the API must not re-open the OOXML package")

    monkeypatch.setattr(package, "inspect_package", explode)

    result, error, outcome = _executor()._predict_ooxml_document(
        "C:/unused.docx",
        "sample.docx",
        {
            "ooxml": {
                "package_readable": True,
                "subtype": "docx",
                "has_content_types": True,
                "content_types_readable": True,
                "root_part_present": True,
                "is_presentationml": False,
                "limits_truncated": False,
                "features": None,
            }
        },
    )

    assert result is None
    assert outcome == "unavailable"
    assert "worker did not provide OOXML structural features" in error


def test_incomplete_msi_bundle_withholds_instead_of_reparsing(monkeypatch) -> None:
    import malguard.ml.msi_document_features as features

    calls: list[Path] = []

    def extract(path: Path):
        calls.append(path)
        raise AssertionError("the API must not re-read the MSI")

    monkeypatch.setattr(features, "extract_msi_ml_features", extract)

    result, error, outcome = _executor()._predict_msi(
        "C:/unused.msi",
        "sample.msi",
        {
            "msi": {
                "inventory_readable": True,
                "confirmed": True,
                "features": None,
            }
        },
    )

    assert calls == []
    assert result is None
    assert outcome == "unavailable"
    assert "worker did not provide MSI features" in error


def test_incomplete_archive_bundle_withholds_instead_of_reparsing(
    tmp_path: Path, monkeypatch
) -> None:
    import malguard.ml.archive_zip_features as features

    path = tmp_path / "sample.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", "x")

    def extract(_path):
        raise AssertionError("the API must not re-read the archive")

    monkeypatch.setattr(features, "extract_zip_features", extract)

    result, error, outcome = _executor()._predict_archive(
        str(path),
        "sample.zip",
        {"archive": {"format": "zip", "features": None}},
    )

    assert result is None
    assert outcome == "unavailable"
    assert "worker archive features are missing" in error


def test_worker_rejection_preserves_the_explicit_state() -> None:
    from malguard.execution.contracts import AnalysisJob, WorkerOutcome

    job = AnalysisJob(
        analysis_id="0f7f8f22-1111-4222-8333-444444444444",
        storage_path="C:/unused",
        file_name="sample.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1,
    )

    try:
        AnalysisExecutor._require_features(
            WorkerOutcome(ok=False, state="protocol_error", features={"leak": 1}), job
        )
    except _WorkerRejection as exc:
        assert exc.worker_error_kind == "protocol_error"
    else:  # pragma: no cover - the assertion is the point
        raise AssertionError("non-ok worker state must not yield features")
