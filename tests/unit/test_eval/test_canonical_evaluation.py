"""Focused tests for the canonical evaluation script (M43/M43.1).

These tests are synthetic contract tests: they never touch the real EMBER
dataset, never load the production model, and never run inference on samples.
They lock down evaluation semantics that the real reports depend on:

- Formats that pass the feature contract are evaluated; those that cannot
  fill the contract are refused with a specific blocked status.
- APK and PDF are supported by the universal contract (PE-only structural
  features zero-filled) and are evaluated when dataset validation passes.
- Deduplication is sha256-based, deterministic, and fail-closed on label
  conflicts or invalid labels.
- Undefined metrics stay undefined instead of becoming zero.
- Batch size does not change results.
- Reports separate scope/limitations from measured metrics.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from malguard.ml.compatibility import ModelCompatibility
from malguard.ml.universal_schema import FEATURE_NAMES
from scripts import run_canonical_evaluation as canonical

FILE_SIZE_INDEX = FEATURE_NAMES.index("file_size")


@pytest.fixture(autouse=True)
def _harness_model_is_compatible(monkeypatch: pytest.MonkeyPatch) -> None:
    """These synthetic tests exercise evaluation logic, not routing policy.

    The committed universal compatibility record serves no formats (PE is
    routed to dedicated subtype models), which makes the offline harness
    refuse every dataset. Declare a compatible stand-in here so dedup, label
    validation, metrics and batching stay covered without changing routing.
    """
    monkeypatch.setattr(
        canonical,
        "get_compatibility",
        lambda _target: ModelCompatibility(
            target_analyzer="universal",
            supported_file_types=("pe", "apk", "pdf"),
            schema_version="test-harness",
            rationale="synthetic offline evaluation harness",
        ),
    )


class RecordingModel:
    """Deterministic stand-in model: score is driven by ``file_size``."""

    def __init__(self) -> None:
        self.batch_sizes: list[int] = []

    def predict_proba(self, features: np.ndarray) -> np.ndarray:
        self.batch_sizes.append(len(features))
        malicious = (features[:, FILE_SIZE_INDEX] > 0).astype(float)
        scores = np.where(malicious > 0, 0.9, 0.1)
        return np.column_stack([1.0 - scores, scores])


class ExplodingModel:
    def predict_proba(self, features: np.ndarray) -> np.ndarray:  # pragma: no cover
        raise AssertionError("inference must not run for refused inputs")


def _record(
    sha: str,
    label: object,
    *,
    size: int = 0,
    family: str | None = None,
) -> dict:
    """A PE record that fills the whole contract (see training safety tests)."""
    record: dict = {
        "general": {
            "size": size,
            "entropy": 6.5,
            "is_pe": 1,
            "start_bytes": [0x4D, 0x5A],
        },
        "histogram": [float(i % 256) for i in range(256)],
        "byteentropy": [float(i % 256) for i in range(256)],
        "strings": {
            "numstrings": 12,
            "avlength": 7.5,
            "printables": 90,
            "entropy": 4.1,
            "printabledist": [float(i) for i in range(10)],
            "string_counts": {"http://": 1, "password": 2},
        },
        "datadirectories": [{"size": 4096, "virtual_address": 0x1000} for _ in range(16)],
        "header": {
            "coff": {
                "machine": 34404,
                "number_of_sections": 5,
                "time_date_stamp": 1,
            },
            "optional": {
                "magic": 523,
                "subsystem": 3,
                "dll_characteristics": 0,
                "image_base": 4194304,
                "section_alignment": 4096,
                "file_alignment": 512,
                "size_of_image": 100000,
                "size_of_headers": 512,
                "checksum": 0,
            },
        },
        "section": {
            "sections": [{"size": 100, "entropy": 6.0, "virtual_size": 200} for _ in range(5)],
            "overlay": {"size": 8},
        },
        "imports": {"KERNEL32.dll": ["CreateFileA", "ReadFile"]},
        "exports": ["ordinal"],
        "authenticode": {"num_certs": 1, "self_signed": 0, "parse_error": 0},
        "richheader": [{"x": 1}],
        "pefilewarnings": [],
        "sha256": sha,
        "label": label,
    }
    if family is not None:
        record["family"] = family
    return record


def _apk_record(sha: str, label: object, *, size: int = 411036) -> dict:
    """An APK record that satisfies the feature contract (covers 193/231 features)."""
    return {
        "general": {
            "size": size,
            "entropy": 7.5,
            "is_pe": 0,
            "start_bytes": [80, 75, 3, 4],
        },
        "histogram": [float(i % 256) for i in range(256)],
        "byteentropy": [float(i % 256) for i in range(256)],
        "strings": {
            "numstrings": 12,
            "avlength": 7.5,
            "printables": 90,
            "entropy": 4.1,
            "printabledist": [float(i) for i in range(10)],
            "string_counts": {"http://": 1, "password": 2},
        },
        "datadirectories": [],
        "header": {},
        "section": {},
        "imports": {},
        "exports": [],
        "authenticode": {},
        "richheader": [],
        "pefilewarnings": [],
        "sha256": sha,
        "label": label,
    }


def _pdf_record(sha: str, label: object, *, size: int = 10485760) -> dict:
    """A PDF record that satisfies the feature contract (covers 193/231 features)."""
    return {
        "general": {
            "size": size,
            "entropy": 7.9,
            "is_pe": 0,
            "start_bytes": [37, 80, 68, 70],
        },
        "histogram": [float(i % 256) for i in range(256)],
        "byteentropy": [float(i % 256) for i in range(256)],
        "strings": {
            "numstrings": 12,
            "avlength": 7.5,
            "printables": 90,
            "entropy": 4.1,
            "printabledist": [float(i) for i in range(10)],
            "string_counts": {"http://": 1, "password": 2},
        },
        "datadirectories": [],
        "header": {},
        "section": {},
        "imports": {},
        "exports": [],
        "authenticode": {},
        "richheader": [],
        "pefilewarnings": [],
        "sha256": sha,
        "label": label,
    }


def _configure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    name: str,
    *,
    input_format: str = "pe",
    files: int = 1,
) -> Path:
    data_dir = tmp_path / name
    data_dir.mkdir()
    monkeypatch.setitem(
        canonical.DATASET_CONFIGS,
        name,
        {
            "path": str(data_dir / "*_test.jsonl"),
            "format": input_format,
            "heldout_weeks": files,
        },
    )
    return data_dir


def _write(data_dir: Path, index: int, records: list[dict]) -> None:
    path = data_dir / f"{index:02d}_test.jsonl"
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )


def test_apk_evaluated_when_contract_satisfied(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """APK records that satisfy the feature contract are evaluated."""
    data_dir = _configure(monkeypatch, tmp_path, "APK", input_format="apk")
    # Use a valid APK record that fills the contract (non-PE, missing 38 PE features)
    _write(data_dir, 0, [_apk_record("a", 1)])

    result = canonical.evaluate_format("APK", RecordingModel(), deduplicate=True)

    assert result["status"] == canonical.STATUS_EVALUATED
    assert result["input_format"] == "apk"
    assert result["feature_contract"] == canonical.FEATURE_CONTRACT_VERSION
    assert result["samples_evaluated"] == 1
    assert "metrics" in result


def test_pdf_evaluated_when_contract_satisfied(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """PDF records that satisfy the feature contract are evaluated."""
    data_dir = _configure(monkeypatch, tmp_path, "PDF", input_format="pdf")
    _write(data_dir, 0, [_pdf_record("p", 0)])

    result = canonical.evaluate_format("PDF", RecordingModel(), deduplicate=True)

    assert result["status"] == canonical.STATUS_EVALUATED
    assert result["input_format"] == "pdf"
    assert result["feature_contract"] == canonical.FEATURE_CONTRACT_VERSION
    assert result["samples_evaluated"] == 1
    assert "metrics" in result


def test_missing_dataset_is_unavailable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _configure(monkeypatch, tmp_path, "Win64")

    result = canonical.evaluate_format("Win64", RecordingModel())

    assert result["status"] == canonical.STATUS_UNAVAILABLE
    assert result["reason"] == "dataset_files_missing"
    assert "metrics" not in result


def test_empty_dataset_is_unavailable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win64")
    _write(data_dir, 0, [])

    result = canonical.evaluate_format("Win64", RecordingModel())

    assert result["status"] == canonical.STATUS_UNAVAILABLE
    assert result["reason"] == "no_evaluable_records"


def test_dedup_counts_and_metrics(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(
        data_dir,
        0,
        [
            _record("a", 1, size=10),
            _record("a", 1, size=10),  # exact duplicate row
            _record("b", 0, size=0),
            _record("c", 1, size=10),
            _record("d", 0, size=0),
        ],
    )

    result = canonical.evaluate_format("Win32", RecordingModel(), deduplicate=True)

    assert result["status"] == canonical.STATUS_EVALUATED
    assert result["samples_raw"] == 5
    assert result["samples_evaluated"] == 4
    assert result["duplicates_removed"] == 1
    assert result["labels"] == {"malicious": 2, "benign": 2}
    assert result["metrics"]["accuracy"] == 1.0
    assert result["metrics"]["roc_auc"] == 1.0
    assert result["threshold"] == canonical.THRESHOLD
    assert result["row_accounting_balanced"] is True


def test_dedup_is_deterministic(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(data_dir, 1, [_record("b", 1, size=10), _record("a", 0, size=0)])
    _write(data_dir, 0, [_record("a", 0, size=0), _record("b", 1, size=10)])

    first = canonical.evaluate_format("Win32", RecordingModel(), deduplicate=True)
    second = canonical.evaluate_format("Win32", RecordingModel(), deduplicate=True)

    assert first == second


def test_conflicting_labels_are_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(
        data_dir,
        0,
        [_record("same", 1, size=10), _record("same", 0, size=0)],
    )

    result = canonical.evaluate_format("Win32", ExplodingModel(), deduplicate=True)

    assert result["status"] == canonical.STATUS_BLOCKED_LABEL_CONFLICT
    assert result["reason"] == "conflicting_labels"
    assert result["conflicting_identities"] == 1
    assert "metrics" not in result


@pytest.mark.parametrize("bad_label", [None, 2, "1", True])
def test_invalid_or_missing_label_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_label: object
) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(data_dir, 0, [_record("a", 1, size=10), _record("b", bad_label)])

    result = canonical.evaluate_format("Win32", ExplodingModel(), deduplicate=True)

    assert result["status"] == canonical.STATUS_BLOCKED_BY_LABEL_VALIDATION
    assert result["reason"] == "invalid_or_missing_labels"
    assert result["invalid_label_count"] == 1
    assert result["invalid_label_examples"] == ["b"]
    assert "metrics" not in result


def test_missing_sha_is_skipped_and_counted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(
        data_dir,
        0,
        [_record(None, 1, size=10), _record("a", 0, size=0)],  # type: ignore[arg-type]
    )

    result = canonical.evaluate_format("Win32", RecordingModel(), deduplicate=True)

    assert result["status"] == canonical.STATUS_EVALUATED
    assert result["samples_raw"] == 2
    assert result["samples_evaluated"] == 1
    assert result["missing_sha_count"] == 1
    assert result["row_accounting_balanced"] is True


def test_malformed_record_is_excluded_and_counted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    malformed = _record("bad", 1, size=10)
    del malformed["histogram"]
    _write(data_dir, 0, [malformed, dict(malformed), _record("good", 0, size=0)])

    result = canonical.evaluate_format("Win32", RecordingModel(), deduplicate=True)

    assert result["status"] == canonical.STATUS_EVALUATED
    assert result["samples_raw"] == 3
    assert result["samples_evaluated"] == 1
    assert result["feature_extraction_failures"] == 1
    assert result["duplicates_removed"] == 1
    assert (
        result["samples_evaluated"]
        + result["duplicates_removed"]
        + result["feature_extraction_failures"]
        == result["samples_raw"]
    )
    assert result["feature_extraction_failure_examples"][0].startswith("bad:")
    assert result["row_accounting_balanced"] is True


def test_all_malformed_records_are_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    malformed = _record("bad", 1, size=10)
    del malformed["histogram"]
    _write(data_dir, 0, [malformed])

    result = canonical.evaluate_format("Win32", ExplodingModel(), deduplicate=True)

    assert result["status"] == canonical.STATUS_UNAVAILABLE
    assert result["reason"] == "no_evaluable_records"
    assert result["feature_extraction_failures"] == 1


def test_single_class_auc_is_undefined_not_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(data_dir, 0, [_record("a", 1, size=10), _record("b", 1, size=10)])

    result = canonical.evaluate_format("Win32", RecordingModel(), deduplicate=True)

    assert result["metrics"]["roc_auc"] is None
    assert result["metrics"]["pr_auc"] is None
    assert result["metrics"]["mcc"] is None
    assert result["metrics"]["accuracy"] == 1.0


def test_threshold_parameter_changes_predictions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(data_dir, 0, [_record("a", 1, size=10), _record("b", 0, size=0)])

    result = canonical.evaluate_format("Win32", RecordingModel(), threshold=0.95, deduplicate=True)

    assert result["threshold"] == 0.95
    assert result["confusion_matrix"] == {"tp": 0, "tn": 1, "fp": 0, "fn": 1}


def test_batch_size_does_not_change_metrics(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(
        data_dir,
        0,
        [
            _record("a", 1, size=10),
            _record("b", 0, size=0),
            _record("c", 1, size=10),
            _record("d", 0, size=0),
            _record("e", 1, size=10),
        ],
    )

    monkeypatch.setattr(canonical, "BATCH_SIZE", 1000)
    single_batch = canonical.evaluate_format("Win32", RecordingModel(), deduplicate=True)

    model = RecordingModel()
    monkeypatch.setattr(canonical, "BATCH_SIZE", 2)
    many_batches = canonical.evaluate_format("Win32", model, deduplicate=True)

    assert model.batch_sizes == [2, 2, 1]
    assert single_batch["metrics"] == many_batches["metrics"]
    assert single_batch["confusion_matrix"] == many_batches["confusion_matrix"]


def test_feature_width_mismatch_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(data_dir, 0, [_record("a", 1, size=10)])
    monkeypatch.setattr(canonical, "extract_features", lambda record: np.zeros(5, dtype=np.float64))

    result = canonical.evaluate_format("Win32", ExplodingModel(), deduplicate=True)

    assert result["status"] == canonical.STATUS_BLOCKED_BY_FEATURE_CONTRACT
    assert result["reason"] == "feature_contract_dimension_mismatch"


def test_family_metadata_is_merged_across_duplicates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data_dir = _configure(monkeypatch, tmp_path, "Win32")
    _write(
        data_dir,
        0,
        [
            _record("a", 1, size=10),  # first occurrence has no family
            _record("a", 1, size=10, family="berbew"),
            _record("b", 0, size=0),
            _record("c", 1, size=10),
            _record("d", 0, size=0),
        ],
    )
    monkeypatch.setattr(canonical, "MIN_FAMILY_SAMPLES", 1)

    result = canonical.evaluate_format("Win32", RecordingModel(), deduplicate=True, per_family=True)

    assert result["family_attribution"] == {"attributed": 1, "unknown": 3}
    assert result["per_family"]["berbew"]["samples"] == 1
    assert result["per_family"]["berbew"]["labels"] == {"malicious": 1, "benign": 0}
    # Single-class family AUC is undefined, not fabricated as zero.
    assert result["per_family"]["berbew"]["metrics"]["roc_auc"] is None
    assert result["per_family"]["berbew"]["metrics"]["mcc"] is None


def test_overall_status_matrix() -> None:
    evaluated = {"status": canonical.STATUS_EVALUATED}
    blocked = {"status": canonical.STATUS_BLOCKED_INCOMPATIBLE}
    out_of_scope = {"status": canonical.STATUS_OUT_OF_SCOPE}
    unavailable = {"status": canonical.STATUS_UNAVAILABLE}

    assert canonical._overall_status({}, True) == "unavailable"
    assert canonical._overall_status({"APK": blocked}, True) == "blocked"
    assert canonical._overall_status({"APK": out_of_scope}, True) == "blocked"
    assert canonical._overall_status({"APK": unavailable}, True) == "unavailable"
    assert (
        canonical._overall_status({"Win32": evaluated, "APK": blocked}, True)
        == "complete_with_limitations"
    )
    assert (
        canonical._overall_status({"Win32": evaluated, "APK": out_of_scope}, True)
        == "complete_with_limitations"
    )
    assert canonical._overall_status({"Win32": evaluated}, True) == "canonical_complete"
    assert canonical._overall_status({"Win32": evaluated}, False) == "raw_reproduced"


def test_reports_mark_undefined_and_out_of_scope(tmp_path: Path) -> None:
    results = {
        "evaluation_timestamp": "2026-10-29T00:00:00+00:00",
        "status": "complete_with_limitations",
        "evaluation_mode": "synthetic_public_benchmark",
        "authorized_real": False,
        "threshold": canonical.THRESHOLD,
        "deduplicated": True,
        "heldout_only": True,
        "model": {
            "model_name": "xgboost",
            "model_version": "1.0",
            "model_type": "xgboost",
            "model_sha256": "deadbeef",
        },
        "formats": {
            "Win32": {
                "format": "Win32",
                "status": canonical.STATUS_EVALUATED,
                "input_format": "PE",
                "samples_raw": 2,
                "samples_evaluated": 2,
                "duplicates_removed": 0,
                "missing_sha_count": 0,
                "feature_extraction_failures": 0,
                "row_accounting_balanced": True,
                "feature_extraction_failure_examples": [],
                "deduplicated": True,
                "heldout_only": True,
                "labels": {"malicious": 2, "benign": 0},
                "metrics": {
                    "accuracy": 1.0,
                    "precision": 1.0,
                    "recall": 1.0,
                    "f1": 1.0,
                    "roc_auc": None,
                    "pr_auc": None,
                    "mcc": None,
                },
                "confusion_matrix": {"tp": 2, "tn": 0, "fp": 0, "fn": 0},
                "family_attribution": {"attributed": 0, "unknown": 2},
            },
            "APK": {
                "format": "APK",
                "status": canonical.STATUS_OUT_OF_SCOPE,
                "reason": "pe_only_canonical_scope",
                "message": "APK is outside this PE-scoped run.",
                "input_format": "APK",
                "feature_contract": canonical.FEATURE_CONTRACT_VERSION,
                "samples_raw": 0,
                "samples_evaluated": 0,
            },
        },
    }

    json_path, md_path = canonical.write_results(results, tmp_path)

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["authorized_real"] is False
    assert payload["formats"]["Win32"]["metrics"]["roc_auc"] is None

    markdown = md_path.read_text(encoding="utf-8")
    assert "`undefined`" in markdown
    assert "`blocked_incompatible`" not in markdown
    assert "`out_of_scope`" in markdown
    assert "authorized_real=False" in markdown
    assert "Training-split identities are not available locally" in markdown
    assert "| roc_auc | undefined |" in markdown
    assert "| mcc | undefined |" in markdown


def test_family_table_is_capped_and_caveated(tmp_path: Path) -> None:
    families = {
        f"family_{index:03d}": {
            "samples": index + 1,
            "labels": {"malicious": index + 1, "benign": 0},
            "metrics": {
                "accuracy": 1.0,
                "precision": 1.0,
                "recall": 1.0,
                "f1": 1.0,
                "roc_auc": None,
                "pr_auc": None,
                "mcc": None,
            },
            "confusion_matrix": {"tp": 1, "tn": 0, "fp": 0, "fn": 0},
        }
        for index in range(canonical.MAX_FAMILIES_IN_REPORT + 5)
    }
    results = {
        "evaluation_timestamp": "2026-10-29T00:00:00+00:00",
        "status": "canonical_complete",
        "evaluation_mode": "synthetic_public_benchmark",
        "authorized_real": False,
        "threshold": canonical.THRESHOLD,
        "deduplicated": True,
        "heldout_only": True,
        "model": {
            "model_name": "xgboost",
            "model_version": "1.0",
            "model_type": "xgboost",
            "model_sha256": "deadbeef",
        },
        "formats": {
            "Win32": {
                "format": "Win32",
                "status": canonical.STATUS_EVALUATED,
                "input_format": "PE",
                "samples_raw": 10,
                "samples_evaluated": 10,
                "duplicates_removed": 0,
                "missing_sha_count": 0,
                "feature_extraction_failures": 0,
                "row_accounting_balanced": True,
                "feature_extraction_failure_examples": [],
                "deduplicated": True,
                "heldout_only": True,
                "labels": {"malicious": 10, "benign": 0},
                "metrics": {
                    "accuracy": 1.0,
                    "precision": 1.0,
                    "recall": 1.0,
                    "f1": 1.0,
                    "roc_auc": None,
                    "pr_auc": None,
                    "mcc": 0.0,
                },
                "confusion_matrix": {"tp": 10, "tn": 0, "fp": 0, "fn": 0},
                "family_attribution": {"attributed": 10, "unknown": 0},
                "per_family": families,
                "families_below_min_samples": 3,
            }
        },
    }

    _, md_path = canonical.write_results(results, tmp_path)
    markdown = md_path.read_text(encoding="utf-8")

    rows = [line for line in markdown.splitlines() if line.startswith("| family_")]
    assert len(rows) == canonical.MAX_FAMILIES_IN_REPORT
    # Largest family first, then descending sample counts.
    assert rows[0].startswith(f"| family_{len(families) - 1:03d} |")
    assert "5 further families are omitted" in markdown
    assert "family metadata is attached to malware submissions only" in markdown
    assert "undefined ROC-AUC and MCC" in markdown
    assert all(row.endswith("| undefined | undefined |") for row in rows)
    assert "Families below 10 samples omitted: 3" in markdown
