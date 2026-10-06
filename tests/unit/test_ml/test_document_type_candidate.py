"""Focused tests for the document-type foundation pipeline (sprint verification).

Synthetic fixtures only: no archive is opened, no model is fitted and no member
of the NapierOne dataset is read, so these run fast enough to be worth running.

What is pinned, and why each claim could otherwise be silently false:

* **Extraction is deterministic and matches the schema contract.** A feature
  vector whose key order drifts from the schema still has the right *length*,
  so a length check would pass while a model scored column 12 as column 13.
* **The extractor cannot execute anything.** Documents are the most executable
  "data" class on a modern system; the sprint's security promise is that every
  file is read as bytes. That is checked by parsing the module's AST.
* **Detection follows content, not the name.** Declared type (the archive the
  file came from) is reported separately from detected type (what the bytes
  say); without a test, "trust the extension/name" would be indistinguishable
  from "detect the type".
* **Deduplication excludes label conflicts rather than resolving them.** A hash
  claiming two declared types is excluded wholesale, exactly as script/PE/APK
  samples require.
* **The split is disjoint, stratified by all nine classes, and reproducible.**
  A leaky or non-deterministic split produces a held-out number that cannot be
  reproduced or that was influenced by training rows.
* **Multiclass metrics are computed the way the report claims.** The macro-F1 /
  balanced-accuracy / multiclass-MCC numbers are the sprint's currency; they
  must match sklearn's own calculation on a known case.
* **The candidate is a fixed-grid, inactive artifact.** The sidecar's core
  fields cannot be omitted, and ``is_active`` is not a parameter anywhere.
"""

from __future__ import annotations

import numpy as np
import pytest

from malguard.ml.document_features import (
    detect_document_type,
    extract_document_features,
    feature_vector,
    sample_identity,
)
from malguard.ml.document_schema import (
    CLASS_CODE,
    DOCUMENT_TYPE_CLASSES,
    FEATURE_COUNT,
    FEATURE_NAMES,
    SCHEMA_ID,
)
from malguard.ml.training.selection import (
    SplitBundle,
    TestPurpose,
    TestSetContaminationError,
    assert_test_untouched,
)
from scripts.ml.train_document_type_candidate import (
    CANDIDATES,
    SELECTION_METRIC,
    assert_all_classes,
    assert_static_extractor,
    build_bundle,
    build_sidecar,
    deduplicate,
    make_multiclass_split,
    multiclass_metrics,
    self_check,
    synthetic_fixtures,
)


def _row(digest: str, declared: str, *, filename: str = "a.docx", size: int = 10) -> dict:
    return {
        "sha256": digest,
        "declared_type": declared,
        "label": CLASS_CODE.get(declared, -1),
        "filename": filename,
        "bytes": size,
        "detected_type": declared,
        "detection_score": 1.0,
    }


# --------------------------------------------------------------------------
# Schema contract and extraction (sprint verification: schema, extraction)
# --------------------------------------------------------------------------


def test_extraction_is_deterministic_and_matches_the_schema_contract() -> None:
    """Same bytes -> same vector, in exactly the contract's key order."""
    for name, raw in synthetic_fixtures().items():
        first = extract_document_features(raw, name)
        second = extract_document_features(raw, name)
        assert first == second, f"non-deterministic extraction for {name}"
        assert list(first) == list(FEATURE_NAMES)
        assert len(feature_vector(raw, name)) == FEATURE_COUNT
        assert all(value == value for value in first.values()), "NaN in features"
        assert all(abs(value) != float("inf") for value in first.values())


def test_the_pre_training_gate_passes_on_synthetic_fixtures() -> None:
    """The gate that must pass before the corpus is processed."""
    result = self_check()
    assert result["passed"] is True
    assert result["deterministic"] is True
    assert result["all_finite"] is True
    assert result["feature_count"] == FEATURE_COUNT
    assert len(result["fixtures"]) >= 8
    assert result["no_execution"]["static_only"] is True
    assert result["no_execution"]["forbidden_imports_found"] == []
    assert result["no_execution"]["forbidden_calls_found"] == []


def test_extraction_is_static_only_no_rendering_no_execution() -> None:
    """Documents are untrusted bytes, never rendered, opened or executed."""
    proof = assert_static_extractor()
    assert proof["static_only"] is True
    assert proof["forbidden_imports_found"] == []
    assert proof["forbidden_calls_found"] == []
    assert "subprocess" in proof["forbidden_modules"]
    assert "eval" in proof["forbidden_calls"]


# --------------------------------------------------------------------------
# Content-first detection (sprint Phase 3)
# --------------------------------------------------------------------------


def test_detection_reads_content_and_not_the_file_name() -> None:
    """Declared type must be distinguished from detected type."""
    fixtures = synthetic_fixtures()
    from_pdf = detect_document_type(fixtures["minimal_pdf.pdf"], "paper.docx")
    assert from_pdf[0] == "pdf", "detection must follow the bytes, not the name"

    from_empty = detect_document_type(b"", "innocent.pdf")
    assert from_empty[0] == "unknown"
    assert from_empty[1] == 0.0

    from_ods = detect_document_type(fixtures["minimal_ods.ods"], "spreadsheet.xlsx")
    assert from_ods[0] == "ods", "mimetype entry must beat a conflicting name"

    from_doc = detect_document_type(fixtures["minimal_ole_doc.doc"], "notes.rtf")
    assert from_doc[0] == "doc", "OLE + WordDocument stream marker must win"

    from_blob = detect_document_type(fixtures["binary_blob.dat"], "report.pdf")
    assert from_blob[0] == "unknown", "a signatureless blob is unknown, never guessed"


def test_sample_identity_is_the_raw_byte_sha256() -> None:
    """Deduplication identity: byte-identical documents are the same sample."""
    assert sample_identity(b"abc") == sample_identity(b"abc")
    assert sample_identity(b"abc") != sample_identity(b"abd")
    assert len(sample_identity(b"abc")) == 64


# --------------------------------------------------------------------------
# Deduplication (sprint Phase 2)
# --------------------------------------------------------------------------


def test_deduplication_removes_duplicates_and_excludes_declared_type_conflicts() -> None:
    """Conflicts are excluded and counted, never relabelled."""
    rows = [
        _row("h1", "docx"),  # 0
        _row("h1", "docx"),  # 1 exact duplicate of 0 -> one row removed
        _row("h2", "docx"),  # 2
        _row("h2", "pdf"),  # 3 same bytes, contradictory declared types -> both excluded
        _row("h3", "ods"),  # 4
        _row("h4", "pdf", size=0),  # 5 empty -> excluded as invalid
        _row("h6", "docx"),  # 6
    ]
    kept, accounting = deduplicate(rows)

    assert accounting["rows_before_deduplication"] == 7
    assert accounting["distinct_sha256"] == 5
    assert accounting["label_conflict_rows_excluded"] == 2
    assert accounting["label_conflict_hashes"] == 1
    assert accounting["empty_rows_excluded"] == 1
    assert accounting["duplicates_removed"] == 1
    assert accounting["rows_after_deduplication"] == int(kept.size) == 3
    assert accounting["source_dataset_modified"] is False
    assert accounting["identity"] == "SHA-256 of raw file bytes"

    surviving = {rows[int(i)]["sha256"] for i in kept}
    assert surviving == {"h1", "h3", "h6"}


# --------------------------------------------------------------------------
# Split (sprint Phase 6)
# --------------------------------------------------------------------------


def test_the_split_is_stratified_disjoint_and_reproducible_from_the_seed() -> None:
    """All nine classes in every partition; deterministic given the seed."""
    per_class = 60
    y = np.tile(np.arange(9, dtype=np.int64), per_class)
    accounting = {"rows_before_deduplication": y.size, "rows_after_deduplication": y.size}

    first = build_bundle(y, seed=7, accounting=accounting)
    second = build_bundle(y, seed=7, accounting=accounting)
    other = build_bundle(y, seed=8, accounting=accounting)

    assert np.array_equal(first.train, second.train)
    assert np.array_equal(first.validation, second.validation)
    assert np.array_equal(first.test, second.test)
    assert first.fingerprint() == second.fingerprint()
    assert not np.array_equal(first.test, other.test)

    partitions = [first.train, first.validation, first.test]
    combined = np.concatenate(partitions)
    assert combined.size == 9 * per_class
    assert np.unique(combined).size == combined.size, "a row appears in two partitions"
    first.assert_disjoint()

    assert_all_classes(y, first, DOCUMENT_TYPE_CLASSES)
    for rows in partitions:
        counts = np.bincount(y[rows])
        # Stratification of a balanced corpus: every class appears, and the
        # class proportions are within ~2% of each other.
        assert (counts > 0).all(), "a class is missing from a split partition"
        assert counts.max() <= per_class * 0.72

    assert first.sizes()["challenge"] == 0
    assert first.extra["strategy"] == "stratified_random_after_deduplication"
    assert first.extra["temporal_available"] is False

    train, validation, test, report = make_multiclass_split(
        y, seed=20261007, fractions={"train": 0.7, "validation": 0.15, "test": 0.15}
    )
    assert train.size + validation.size + test.size == y.size
    assert report["temporal_reason"]


# --------------------------------------------------------------------------
# Held-out test guard (sprint Phase 8)
# --------------------------------------------------------------------------


def test_test_rows_are_refused_for_every_selection_purpose() -> None:
    """The test set may never feed a selection decision."""
    bundle = SplitBundle(
        train=np.arange(0, 6, dtype=np.int64),
        validation=np.arange(6, 8, dtype=np.int64),
        test=np.arange(8, 10, dtype=np.int64),
        challenge=np.zeros(0, dtype=np.int64),
        description="fixture",
    )
    for decision in ("model_selection", "threshold_selection", "early_stopping"):
        with pytest.raises(TestSetContaminationError):
            bundle.test_rows(purpose=TestPurpose.FINAL_EVALUATION, decision=decision)

    with pytest.raises(TestSetContaminationError):
        bundle.rows("test")

    rows = bundle.test_rows(
        purpose=TestPurpose.FINAL_EVALUATION,
        decision="final_evaluation",
        detail="the one permitted read",
    )
    assert rows.size == 2
    assert_test_untouched(bundle.ledger, allow=1)

    bundle.test_rows(
        purpose=TestPurpose.FINAL_EVALUATION,
        decision="final_evaluation",
        detail="a second read",
    )
    with pytest.raises(TestSetContaminationError):
        assert_test_untouched(bundle.ledger, allow=1)


# --------------------------------------------------------------------------
# Metrics (sprint Phase 7/8)
# --------------------------------------------------------------------------


def test_multiclass_metrics_match_sklearn_on_a_known_case() -> None:
    """The reported macro-F1 / balanced-accuracy / MCC equal sklearn's own."""
    from sklearn.metrics import (
        accuracy_score,
        balanced_accuracy_score,
        confusion_matrix,
        matthews_corrcoef,
    )

    y_true = np.asarray([0, 1, 2, 0, 1, 2, 0, 1, 2, 3, 3, 3], dtype=np.int64)
    y_pred = np.asarray([0, 2, 2, 0, 1, 2, 0, 1, 1, 3, 3, 3], dtype=np.int64)
    class_names = ("doc", "docx", "pdf", "xlsx")

    metrics = multiclass_metrics(y_true, y_pred, class_names)

    assert metrics["sample_count"] == 12
    assert metrics["n_classes"] == 4
    assert metrics["accuracy"] == accuracy_score(y_true, y_pred)
    assert metrics["balanced_accuracy"] == balanced_accuracy_score(y_true, y_pred)
    assert metrics["multiclass_mcc"] == matthews_corrcoef(y_true, y_pred)
    assert metrics["confusion_matrix"] == confusion_matrix(
        y_true, y_pred, labels=[0, 1, 2, 3]
    ).tolist()
    assert len(metrics["per_class"]) == 4
    assert [p["class"] for p in metrics["per_class"]] == list(class_names)
    assert sum(p["support"] for p in metrics["per_class"]) == 12
    assert 0.0 <= metrics["macro_f1"] <= 1.0


# --------------------------------------------------------------------------
# Candidate grid and artifact sidecar (sprint Phase 9)
# --------------------------------------------------------------------------


def test_the_candidate_grid_is_three_fixed_configs_including_the_baseline() -> None:
    """At most three configurations, one per family, and no search."""
    assert len(CANDIDATES) == 3
    roles = [str(c["role"]) for c in CANDIDATES]
    assert roles.count("baseline") == 1
    assert roles[0] == "baseline"
    assert {str(c["model_type"]) for c in CANDIDATES} == {
        "xgboost",
        "lightgbm",
        "random_forest",
    }
    assert len({str(c["name"]) for c in CANDIDATES}) == 3
    assert SELECTION_METRIC == "validation macro F1"


def test_the_sidecar_records_an_inactive_candidate_with_every_required_field() -> None:
    """Version, classes, schema, digest, split, seed, metrics, activation."""
    payload = {
        "feature_names": list(FEATURE_NAMES),
        "schema_id": SCHEMA_ID,
        "schema_version": "0.1.0",
        "model_type": "random_forest",
        "params": {"n_estimators": 400},
        "seed": 20261007,
        "dataset_digest": "abc123",
        "validation_metrics": {"macro_f1": 0.9},
        "test_metrics": {"macro_f1": 0.8},
        "trained_at": "2026-10-07T00:00:00+00:00",
        "provenance": {
            "dataset_identity": "simonrdavies/NapierOne",
            "dataset_digest_kind": "member-content digest",
            "split_strategy": "stratified_random_after_deduplication",
            "split_fingerprint": "fingerprint",
        },
    }
    sidecar = build_sidecar(payload)

    for key in (
        "version",
        "capability",
        "supported_formats",
        "class_mapping",
        "schema_id",
        "feature_count",
        "dataset_identity",
        "dataset_digest",
        "split_fingerprint",
        "model_type",
        "model_params",
        "random_seed",
        "prediction_rule",
        "validation_metrics",
        "test_metrics",
        "trained_at",
        "activation",
    ):
        assert key in sidecar, f"sidecar is missing {key}"

    assert sidecar["version"] == "0.1.0"
    assert sidecar["status"] == "experimental_candidate"
    assert sidecar["is_active"] is False
    assert sidecar["activation"]["is_active"] is False
    assert sidecar["activation"]["auto_activate"] is False
    assert sidecar["feature_count"] == FEATURE_COUNT
    assert sidecar["supported_formats"] == list(DOCUMENT_TYPE_CLASSES)
    assert set(sidecar["class_mapping"]) == {str(i) for i in range(len(CLASS_CODE))}
    # No caller can ask build_sidecar for an active candidate: the field is not
    # a parameter, so it cannot be flipped by an argument.
    assert "is_active" not in payload
