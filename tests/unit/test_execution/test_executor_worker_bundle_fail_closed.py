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


def test_sandbox_apk_missing_worker_payload_does_not_fall_back_to_api_parser(
    monkeypatch,
) -> None:
    from config.settings import settings

    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", True)

    def explode(*args, **kwargs):
        raise AssertionError("sandboxed API must not parse APK bytes")

    monkeypatch.setattr("malguard.execution.executor._apk_inference_service", explode)
    result, error, outcome = _executor()._predict_apk(
        "/not-mounted/sample.apk",
        "sample.apk",
        apk_payload=None,
    )

    assert result is None
    assert outcome == "unavailable"
    assert "API-side parsing is disabled" in error


def test_sandbox_script_missing_worker_payload_does_not_fall_back_to_api_parser(
    monkeypatch,
) -> None:
    from config.settings import settings

    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", True)

    def explode(*args, **kwargs):
        raise AssertionError("sandboxed API must not parse script bytes")

    monkeypatch.setattr("malguard.execution.executor._script_inference_service", explode)
    result, error, outcome = _executor()._predict_script(
        "/not-mounted/sample.ps1",
        "sample.ps1",
    )

    assert result is None
    assert outcome == "unavailable"
    assert "API-side parsing is disabled" in error


def test_sandbox_archive_without_worker_metadata_does_not_read_sample(
    monkeypatch,
) -> None:
    from config.settings import settings

    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", True)

    def explode(*args, **kwargs):
        raise AssertionError("sandboxed API must not inspect archive bytes")

    executor = _executor()
    monkeypatch.setattr(executor, "_identify_archive_format", explode)

    result, error, outcome = executor._predict_archive(
        "/not-mounted/sample.zip",
        "sample.zip",
        {"_error": "worker enrichment unavailable"},
    )

    assert result is None
    assert outcome == "unavailable"
    assert "worker enrichment unavailable" in error


def test_pe_subtype_uses_worker_features_without_reading_sample_path(monkeypatch) -> None:
    from types import SimpleNamespace

    from config.settings import settings
    from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE, PESubtype

    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", True)
    monkeypatch.setattr(
        "malguard.execution.executor.detect_pe_subtype",
        lambda features: SimpleNamespace(subtype=PESubtype.WIN32),
    )

    result = _executor()._pe_subtype(
        {"machine": 0x14C, CLR_HEADER_FEATURE: 0.0},
        "pe",
        "/not-mounted/sample.exe",
    )

    assert result == PESubtype.WIN32.value


def test_script_worker_payload_is_consumed_without_api_reparse(monkeypatch) -> None:
    from malguard.mobile.script_inference import ScriptInferenceResult

    payload = ScriptInferenceResult(
        file_name="sample.ps1",
        sha256="a" * 64,
        detected_language="powershell",
        status="completed",
        inference_status="completed",
        prediction="Suspicious",
        probability=0.97,
        threshold=0.5,
        ai_model_available=True,
        ai_model_active=True,
        language_eligible=True,
        governance={"name": "powershell_candidate_v0.1.0", "version": "0.1.0"},
    ).as_dict()
    executor = _executor()
    monkeypatch.setattr(
        executor,
        "_govern_ml_result",
        lambda result, sidecar=None: result,
    )

    def explode(*args, **kwargs):
        raise AssertionError("sandboxed API must not reopen script bytes")

    monkeypatch.setattr("malguard.execution.executor._script_inference_service", explode)
    result, error, outcome = executor._predict_script(
        "/not-mounted/sample.ps1",
        "sample.ps1",
        script_payload=payload,
    )

    assert error is None
    assert outcome == "predicted"
    assert result.prediction == 1
    assert result.confidence == 0.97
