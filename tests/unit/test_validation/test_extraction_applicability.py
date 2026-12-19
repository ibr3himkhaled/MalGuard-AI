"""Not applicable is not a missing measurement.

A .bat cannot express a PowerShell-only feature and a .zip scan never produces a
nesting depth. Recording those as policy fills made a fully measured file report
a partial extraction, which is why a correct analysis read "Incomplete". These
tests pin the distinction: not-applicable names are reported on their own line,
never counted as defaults, and never bound completeness.
"""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.archive.features import extract_archive_features
from malguard.analyzers.script.features import extract_script_features
from malguard.execution.worker import _extraction_provenance
from malguard.validation.extraction import (
    ExtractionRecord,
    ExtractionStatus,
    build_extraction_record,
)


def _record(**kwargs) -> ExtractionRecord:
    return build_extraction_record("script", {"a": 1.0, "b": 0.0}, **kwargs)


def test_a_not_applicable_fill_does_not_forbid_complete() -> None:
    record = _record(not_applicable_names=("b",))

    assert record.status is ExtractionStatus.COMPLETE
    assert record.not_applicable_names == ("b",)
    assert record.default_value_names == ()


def test_a_genuine_default_still_reads_partial() -> None:
    record = _record(default_value_names=("b",))

    assert record.status is ExtractionStatus.PARTIAL
    assert record.default_value_names == ("b",)


def test_the_two_categories_are_reported_separately() -> None:
    record = _record(default_value_names=("a", "b"), not_applicable_names=("b",))

    assert record.not_applicable_names == ("b",)
    assert record.default_value_names == ("a",)
    assert record.status is ExtractionStatus.PARTIAL


def test_the_record_round_trips_through_its_serialised_form() -> None:
    record = _record(not_applicable_names=("b",))

    rebuilt = ExtractionRecord.from_dict(record.as_dict())

    assert rebuilt is not None
    assert rebuilt.not_applicable_names == ("b",)
    assert rebuilt.status is ExtractionStatus.COMPLETE


def _batch_script(tmp_path: Path) -> Path:
    path = tmp_path / "run.bat"
    path.write_text("@echo off\ncopy a b\ndel c\n", encoding="utf-8")
    return path


def test_a_batch_script_reports_powershell_features_as_not_applicable(
    tmp_path: Path,
) -> None:
    defaults: set[str] = set()
    not_applicable: set[str] = set()

    extract_script_features(
        _batch_script(tmp_path),
        defaults_out=defaults,
        not_applicable_out=not_applicable,
    )

    assert {"has_iex", "has_download", "has_exec"} <= not_applicable
    assert not defaults, f"a scanned .bat must not report policy fills: {sorted(defaults)}"


def test_a_batch_script_through_the_worker_reads_a_complete_extraction(
    tmp_path: Path,
) -> None:
    """The end of the chain: the envelope the completion rule reads."""
    record = _extraction_provenance(
        "script",
        "script",
        extract_script_features(_batch_script(tmp_path)),
        None,
        default_value_names=set(),
        contract_default_value_names=set(),
        not_applicable_names={"has_iex", "has_download", "has_exec"},
    )

    assert record["status"] == "complete"
    assert record["not_applicable_names"]
    assert not record["default_value_names"]


def test_a_zip_reports_the_unproduced_depth_feature_as_not_applicable(
    tmp_path: Path,
) -> None:
    import zipfile

    archive = tmp_path / "sample.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("readme.txt", "hello")

    not_applicable: set[str] = set()
    defaults: set[str] = set()
    extract_archive_features(
        archive, defaults_out=defaults, not_applicable_out=not_applicable
    )

    assert "max_nested_depth" in not_applicable
    assert "max_nested_depth" not in defaults


def _core(record: dict, *, file_type: str = "script") -> dict:
    """The completion rule, fed exactly what the extraction envelope carries."""
    from malguard.common.analysis_state import derive_core_analysis

    return derive_core_analysis(
        extraction_status=record["status"],
        model_input_status=record["status"],
        structural_status="validated",
        ml_coverage="not_applicable_no_model",
        file_type=file_type,
        archive_member_inspection_complete=True,
    )


def test_a_batch_script_with_nothing_missing_reads_complete(tmp_path: Path) -> None:
    record = _extraction_provenance(
        "script",
        "script",
        extract_script_features(_batch_script(tmp_path)),
        None,
        default_value_names=set(),
        not_applicable_names={"has_iex", "has_download", "has_exec"},
    )

    core = _core(record)

    assert record["status"] == "complete"
    assert core["complete"] is True, core["incomplete_reasons"]
    assert core["label"] == "Analysis Complete"


def test_a_zip_with_a_finished_walk_reads_complete(tmp_path: Path) -> None:
    import zipfile

    archive = tmp_path / "sample.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("readme.txt", "hello")
    defaults: set[str] = set()
    not_applicable: set[str] = set()
    features = extract_archive_features(
        archive, defaults_out=defaults, not_applicable_out=not_applicable
    )
    record = _extraction_provenance(
        "archive",
        "archive",
        features,
        None,
        default_value_names=defaults,
        not_applicable_names=not_applicable,
    )

    core = _core(record, file_type="archive")

    assert record["status"] == "complete", sorted(record["default_value_names"])
    assert core["complete"] is True, core["incomplete_reasons"]


def test_a_genuine_default_still_reads_partial(tmp_path: Path) -> None:
    """The distinction has to cut both ways, or it is just a relabelling."""
    record = _extraction_provenance(
        "script",
        "script",
        extract_script_features(_batch_script(tmp_path)),
        None,
        default_value_names={"file_size"},
        not_applicable_names={"has_iex"},
    )

    core = _core(record)

    assert record["status"] == "partial"
    assert core["complete"] is False
    assert "static_extraction:partial" in core["incomplete_reasons"]
